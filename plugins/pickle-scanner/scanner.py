#!/usr/bin/env python3
"""Cigua reference model-file scanner (Scanner plugin, stdlib only).

Walks pickle opcodes with ``pickletools``' opcode table (INT and LONG read in
base 0, as the unpickler reads them) and NEVER unpickles or loads a model.
The unpickler's stack and memo are modelled from the opcodes' stack
effects, so STACK_GLOBAL names what is really on the stack; a global it cannot
resolve is recorded as ``<unknown>``. Files are selected by content, not by name:

* every regular file is sniffed for a protocol 2+ pickle header; protocol 0/1
  heuristics apply only to model extensions (text files look like protocol 0),
  and a model file whose first byte is any opcode that can start a pickle is
  walked too, counting only named globals
* gzip, zlib, bz2 and xz/lzma streams are unwrapped (bounded) and sniffed
  again, every concatenated stream included (as gzip.open and joblib read them)
* every member of zip archives (PyTorch, Keras) and tar archives (legacy
  ``torch.save``) is scanned the same way
* NumPy ``.npy`` object arrays (a pickle after the header)
* the NumPy arrays that joblib writes between the opcodes of a pickle: its unpickler reads their
  bytes (padding, then count * itemsize bytes, or the pickle of an object array) and goes on after
  them with the same stack and memo, so the walk does too, and a file is also walked as
  ``pickle.load`` reads it, which takes those bytes for opcodes, for dangerous imports. Where the
  walk cannot tell where the opcodes go on (a dtype it does not size, a shape that is no tuple of
  numbers, an array past the end of the file, a frame that goes on after the wrapper) the rest of
  the file is reported as not read
* the bytes that a reader copies and does not unpickle (a tensor of a PyTorch
  archive, a ``.npy`` file whose header names no Python objects) are walked
  too, but only an import by a known name is reported: weights can start with
  any opcode, and a few of them look like an import without a name
* the bytes a pickle passes to ``torch.storage._load_from_bytes`` (``pickle.dumps``
  of a tensor writes such calls), read as ``torch.load`` reads them: the five
  pickles of the legacy format. A call the walk cannot follow, or bytes in
  any other form (a zip archive too), leaves the import critical
* the text a pickle passes to what it calls: a class of a package the scanner
  does not know, called with text that could be a command, and a container or
  a torch or numpy callable called with text that no genuine pickle gives it
* Python modules lying beside the model under a name the pickle imports
* structural checks: Keras Lambda layers (``.keras`` config.json, HDF5, and
  ``keras_metadata.pb`` beside a SavedModel), their JSON escapes read,
  chat templates with Jinja sandbox escapes (GGUF metadata, the
  ``chat_template`` field of tokenizer JSON such as tokenizer_config.json, and
  ``.jinja`` files in a model directory), read as written and for the names a
  template builds from parts (``'__glo' ~ 'bals__'``): the text that each
  variable, key and macro parameter may hold is followed through Jinja's
  operators, filters and statements to the places that read an attribute by a
  computed name, and what cannot be followed there is reported (high),
  ONNX external data that points outside the model directory, a TensorFlow
  graph (``.pb``, ``.pbtxt``) that holds a WriteFile, ImmutableConst or
  ReadFile operation
* safetensors headers (any ``.safetensors`` file, or a file whose head reads
  as one): the length, JSON, dtypes, shapes and offsets the loader checks,
  every byte after the header in exactly one tensor, and ``__metadata__``

Output: scanner findings as JSON lines (contracts/schemas/scanner-finding.schema.json).
  CG-SC-001 critical  dangerous import (code execution on load), Keras Lambda,
                      chat template escape (GGUF, tokenizer JSON or .jinja)
  CG-SC-001 high      import outside the known-safe list (including <unknown>);
                      a name in small letters that the pickle calls;
                      text passed to a class or a container as described
                      above; an import of a module shipped with the model;
                      bytes after a joblib array that could not be read;
                      ONNX path traversal; TensorFlow WriteFile or ImmutableConst; invalid safetensors header; not
                      scanned (attributes.not_scanned: too large, encrypted,
                      unreadable, nested too deep): an unscanned file fails the
                      gate, it is never read as clean
  CG-SC-001 medium    unparseable pickle; TensorFlow ReadFile; a class of a package outside the
                      standard library and the ML packages, on neither list
                      (a name in small letters too, when the pickle only
                      makes objects of it with NEWOBJ);
                      safetensors metadata holding a pickle or a Jinja
                      sandbox escape
  CG-SC-009 info      every import found (input for custom Rego rules)

This is a reference implementation. Production deployments should add the
upstream ModelScan, picklescan and Fickling plugins (see plugins/index.yaml).
"""

from __future__ import annotations

import ast
import base64
import bz2
import codecs
import fnmatch
import io
import json
import lzma
import math
import mmap
import os
import pickletools
import re
import stat
import struct
import sys
import tarfile
import types
import unicodedata
import zipfile
import zlib

EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".npy", ".npz",
              ".model", ".sav", ".p", ".pck", ".pb", ".dat", ".data", ".weights"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 2 * 1024**3
MAX_DECOMPRESSED = 512 * 1024**2  # per compressed stream or archive member
MAX_DEPTH = 3                     # nested containers (gz in zip in tar ...)
MAX_MEMBERS = 50000               # of an archive: a checkpoint has one for each tensor, tens of thousands in a large one
MAX_LEVELS = 64                   # directories above an archive member, for the modules shipped with a model

# module -> names ("*" = every name; names may be fnmatch globs). An entry
# covers the module and its submodules. Checked before the safe list. Mirrors
# the dangerous sets used by picklescan/ModelScan plus published bypasses.
DANGEROUS = {
    "numpy.testing": "*", "numpy.f2py": "*", "numpy.distutils": "*", "numpy.ctypeslib": "*",
    "numpy": {"load", "loadtxt", "genfromtxt", "fromfile", "fromregex", "memmap", "save", "savez",
              "savez_compressed", "savetxt", "tofile"},
    "torch": {"load", "save", "compile"},
    "torch.serialization": "*", "torch._inductor": "*", "torch.jit": {"load", "save"},
    "torch.storage": {"_load_from_bytes"}, "torch.hub": "*", "torch.distributed": "*",
    "torch.utils.collect_env": "*", "torch.utils.bottleneck": "*", "torch.utils.cpp_extension": "*",
    "torch.utils.data.datapipes": "*", "torch.utils._zip": "*", "torch._dynamo": "*", "torch.fx": "*",
    "torch.package": "*", "torch.multiprocessing": "*", "torch.onnx": "*",
    "pandas": {"read_*", "eval"}, "pandas.io": "*", "pandas.core.computation": "*",
    "sklearn.datasets": "*", "sklearn.externals": "*", "scipy.io": "*", "scipy.weave": "*",
    "transformers.utils.hub": "*", "transformers.dynamic_module_utils": "*",
    "joblib": {"load", "dump"}, "joblib.externals": "*", "joblib.parallel": "*",
    "cProfile": "*", "profile": "*", "timeit": "*", "pip": "*", "bdb": "*", "trace": "*",
    "doctest": "*", "pydoc": "*", "idlelib": "*", "lib2to3": "*", "venv": "*", "ensurepip": "*",
    "distutils": "*", "setuptools": "*", "zipimport": "*", "imp": "*", "pkgutil": "*",
    "os": "*", "posix": "*", "nt": "*", "subprocess": "*", "sys": "*", "socket": "*",
    "shutil": "*", "runpy": "*", "pty": "*", "commands": "*", "webbrowser": "*",
    "ctypes": "*", "_ctypes": "*", "importlib": "*", "marshal": "*", "code": "*", "codeop": "*", "pdb": "*",
    "requests": "*", "urllib": "*", "urllib2": "*", "http": "*", "httplib": "*", "httpx": "*",
    "aiohttp": "*", "asyncio": "*", "multiprocessing": "*", "signal": "*", "tempfile": "*",
    "smtplib": "*", "ftplib": "*", "telnetlib": "*", "poplib": "*", "imaplib": "*", "nntplib": "*",
    "xmlrpc": "*", "socketserver": "*", "ssl": "*", "sqlite3": "*", "shelve": "*", "dbm": "*",
    "threading": "*", "_thread": "*", "concurrent": "*", "pathlib": "*", "fileinput": "*",
    "zipfile": "*", "tarfile": "*", "glob": "*", "logging.config": "*", "platform": "*", "getpass": "*",
    "types": "*", "codecs": {"open"}, "io": {"open", "FileIO", "open_code"}, "_io": {"open", "FileIO", "open_code"},
    "pickle": "*", "_pickle": "*", "cPickle": "*", "dill": "*", "cloudpickle": "*",
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                 "locals", "breakpoint", "input", "delattr", "vars"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                    "execfile", "file", "input", "apply"},
    "operator": {"attrgetter", "methodcaller", "itemgetter"},
    # Third-party packages whose classes run commands, open connections or
    # evaluate text when built: an unknown class elsewhere is only medium, so
    # these are named.
    "sh": "*", "pexpect": "*", "ptyprocess": "*", "plumbum": "*", "paramiko": "*", "fabric": "*", "invoke": "*",
    "docker": "*", "psutil": "*", "pwn": "*", "pwnlib": "*", "urllib3": "*", "websocket": "*", "websockets": "*",
    "boto3": "*", "botocore": "*", "IPython": "*", "jinja2": "*", "yaml": "*", "jsonpickle": "*",
    "functools": {"partial", "reduce"},
}

# Exact callables that genuinely appear in data and tensor pickles.
SAFE_EXACT = {
    "collections.OrderedDict", "collections.defaultdict", "collections.Counter", "collections.deque",
    "_codecs.encode", "copy_reg._reconstructor", "copyreg._reconstructor", "re._compile",
    "decimal.Decimal", "fractions.Fraction", "uuid.UUID",
    "datetime.datetime", "datetime.date", "datetime.time", "datetime.timedelta", "datetime.timezone",
    "io.BytesIO", "_io.BytesIO", "io.StringIO", "_io.StringIO",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core._internal._reconstruct",  # the same function under the module that Python 2 wrote
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer",
    "numpy.ndarray", "numpy.dtype", "numpy.ma.core.MaskedArray", "numpy.ma.MaskedArray", "numpy.ma.core._mareconstruct",
    "numpy.matrix", "numpy.random._pickle.__randomstate_ctor", "numpy.random._pickle.__generator_ctor",
    "numpy.random._pickle.__bit_generator_ctor", "numpy.random.__RandomState_ctor",
    "torch.Tensor", "torch.Size", "torch.device", "torch.dtype", "torch._tensor._rebuild_from_type_v2",
    "torch.nn.parameter.Parameter", "torch.nn.parameter.UninitializedParameter",
    "torch.torch_version.TorchVersion",
    # the result of scipy.optimize: a dict with attribute access, as scipy.optimize.optimize had it before 1.8
    "scipy.optimize._optimize.OptimizeResult", "scipy.optimize.optimize.OptimizeResult", "scipy.optimize.OptimizeResult",
    # plain holders of values that training code pickles with its arguments
    "argparse.Namespace", "accelerate.utils.deepspeed.HfDeepSpeedConfig",
    # an OrderedDict that keeps its items as attributes too and refuses changes: the configuration of a diffusers scheduler
    "diffusers.configuration_utils.FrozenDict",
    # functions that a metric keeps by name: each reduces the tensor it is given
    "torchmetrics.utilities.data.dim_zero_cat", "torchmetrics.utilities.data.dim_zero_max",
    "torchmetrics.utilities.data.dim_zero_mean", "torchmetrics.utilities.data.dim_zero_min",
    "torchmetrics.utilities.data.dim_zero_sum", "torchmetrics.metric.jit_distributed_available",
    # the two metric objects of Keras 2 (tf.keras) that a callbacks.bin keeps: Keras 2 is not among the releases the
    # generated list below is made from, so these two are written by hand; no name of scikit-learn or Keras 3 is
    # (`generate.py check` refuses one)
    "tensorflow.python.keras.metrics.CategoricalAccuracy", "tensorflow.python.keras.metrics.Mean",
}
# The image transforms of torchvision, which a classifier keeps with its weights (Ultralytics does). Read by hand in the
# source of 0.15.2, 0.18.1, 0.20.1, 0.23.0 and 0.29.2: each is defined in all five, none has a hook that a load runs of
# its own (__reduce__, __setstate__, __new__, __setattr__), and the constructors only check and store what they are given.
# `Lambda` is left out, as it holds a function, and so are `RandomTransforms`, the bare base, and torchvision.transforms.v2.
SAFE_EXACT |= {"torchvision.transforms.functional.InterpolationMode"} | {"torchvision.transforms.transforms." + n for n in (
    "CenterCrop ColorJitter Compose ConvertImageDtype ElasticTransform FiveCrop GaussianBlur Grayscale "
    "LinearTransformation Normalize PILToTensor Pad RandomAdjustSharpness RandomAffine RandomApply RandomAutocontrast "
    "RandomChoice RandomCrop RandomEqualize RandomErasing RandomGrayscale RandomHorizontalFlip RandomInvert RandomOrder "
    "RandomPerspective RandomPosterize RandomResizedCrop RandomRotation RandomSolarize RandomVerticalFlip Resize TenCrop "
    "ToPILImage ToTensor").split()}
# BEGIN GENERATED SAFE CLASSES (hack/safelist/generate.py)
# Classes of scikit-learn and Keras by the module and name a pickle gives them, from the releases
#   scikit-learn 1.0.2, 1.1.3, 1.2.2, 1.3.2, 1.4.2, 1.5.2, 1.6.1, 1.7.2, 1.8.0, 1.9.1, 1.10.0
#   keras 3.5.0, 3.8.0, 3.10.0, 3.12.4, 3.14.1, 3.16.0
# each class read in the source of every release that defines it, with what a load runs of it
# 838 names, SHA-256 of the names one to a line, sorted: 3e326cdec6ad4bbd3a92e51fc3140aa90bc9b2cfab778aebcc90ac5ae1d05551
# records: hack/safelist/records/{sklearn,keras}.jsonl, SHA-256 of the files one after the other: a3bbf803697abb4e6ad42feabe30529521edead770ddca3f2b26d9ea82a2beb8
SAFE_CLASSES = frozenset("""
    _loss.CyAbsoluteError
    _loss.CyExponentialLoss
    _loss.CyHalfBinomialLoss
    _loss.CyHalfGammaLoss
    _loss.CyHalfMultinomialLoss
    _loss.CyHalfPoissonLoss
    _loss.CyHalfSquaredError
    _loss.CyHalfTweedieLoss
    _loss.CyHalfTweedieLossIdentity
    _loss.CyHuberLoss
    _loss.CyLossFunction
    _loss.CyPinballLoss
    _loss.__pyx_unpickle_CyAbsoluteError
    _loss.__pyx_unpickle_CyExponentialLoss
    _loss.__pyx_unpickle_CyHalfBinomialLoss
    _loss.__pyx_unpickle_CyHalfGammaLoss
    _loss.__pyx_unpickle_CyHalfMultinomialLoss
    _loss.__pyx_unpickle_CyHalfPoissonLoss
    _loss.__pyx_unpickle_CyHalfSquaredError
    _loss.__pyx_unpickle_CyHalfTweedieLoss
    _loss.__pyx_unpickle_CyHalfTweedieLossIdentity
    _loss.__pyx_unpickle_CyHuberLoss
    _loss.__pyx_unpickle_CyLossFunction
    _loss.__pyx_unpickle_CyPinballLoss
    keras.src.callbacks.callback.Callback
    keras.src.callbacks.csv_logger.CSVLogger
    keras.src.callbacks.early_stopping.EarlyStopping
    keras.src.callbacks.history.History
    keras.src.callbacks.model_checkpoint.ModelCheckpoint
    keras.src.callbacks.monitor_callback.MonitorCallback
    keras.src.callbacks.progbar_logger.ProgbarLogger
    keras.src.callbacks.reduce_lr_on_plateau.ReduceLROnPlateau
    keras.src.callbacks.remote_monitor.RemoteMonitor
    keras.src.callbacks.swap_ema_weights.SwapEMAWeights
    keras.src.callbacks.tensorboard._FileUtilsWriterFactory
    keras.src.callbacks.terminate_on_nan.TerminateOnNaN
    keras.src.legacy.preprocessing.image.BatchFromFilesMixin
    keras.src.legacy.preprocessing.image.DataFrameIterator
    keras.src.legacy.preprocessing.image.Iterator
    keras.src.legacy.preprocessing.image.NumpyArrayIterator
    keras.src.legacy.preprocessing.sequence.TimeseriesGenerator
    keras.src.legacy.preprocessing.text.Tokenizer
    keras.src.metrics.metrics_utils.AUCCurve
    keras.src.metrics.metrics_utils.AUCSummationMethod
    keras.src.metrics.metrics_utils.ConfusionMatrix
    sklearn._loss._loss.CyAbsoluteError
    sklearn._loss._loss.CyExponentialLoss
    sklearn._loss._loss.CyHalfBinomialLoss
    sklearn._loss._loss.CyHalfGammaLoss
    sklearn._loss._loss.CyHalfMultinomialLoss
    sklearn._loss._loss.CyHalfPoissonLoss
    sklearn._loss._loss.CyHalfSquaredError
    sklearn._loss._loss.CyHalfTweedieLoss
    sklearn._loss._loss.CyHalfTweedieLossIdentity
    sklearn._loss._loss.CyHuberLoss
    sklearn._loss._loss.CyLossFunction
    sklearn._loss._loss.CyPinballLoss
    sklearn._loss._loss.__pyx_unpickle_CyAbsoluteError
    sklearn._loss._loss.__pyx_unpickle_CyExponentialLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfBinomialLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfGammaLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfMultinomialLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfPoissonLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfSquaredError
    sklearn._loss._loss.__pyx_unpickle_CyHalfTweedieLoss
    sklearn._loss._loss.__pyx_unpickle_CyHalfTweedieLossIdentity
    sklearn._loss._loss.__pyx_unpickle_CyHuberLoss
    sklearn._loss._loss.__pyx_unpickle_CyLossFunction
    sklearn._loss._loss.__pyx_unpickle_CyPinballLoss
    sklearn._loss.glm_distribution.DistributionBoundary
    sklearn._loss.glm_distribution.ExponentialDispersionModel
    sklearn._loss.glm_distribution.GammaDistribution
    sklearn._loss.glm_distribution.InverseGaussianDistribution
    sklearn._loss.glm_distribution.NormalDistribution
    sklearn._loss.glm_distribution.PoissonDistribution
    sklearn._loss.glm_distribution.TweedieDistribution
    sklearn._loss.link.BaseLink
    sklearn._loss.link.HalfLogitLink
    sklearn._loss.link.IdentityLink
    sklearn._loss.link.Interval
    sklearn._loss.link.LogLink
    sklearn._loss.link.LogitLink
    sklearn._loss.link.MultinomialLogit
    sklearn._loss.loss.AbsoluteError
    sklearn._loss.loss.ArrayAPILossMixin
    sklearn._loss.loss.BaseLoss
    sklearn._loss.loss.ExponentialLoss
    sklearn._loss.loss.HalfBinomialLoss
    sklearn._loss.loss.HalfBinomialLossArrayAPI
    sklearn._loss.loss.HalfGammaLoss
    sklearn._loss.loss.HalfMultinomialLoss
    sklearn._loss.loss.HalfMultinomialLossArrayAPI
    sklearn._loss.loss.HalfPoissonLoss
    sklearn._loss.loss.HalfPoissonLossArrayAPI
    sklearn._loss.loss.HalfSquaredError
    sklearn._loss.loss.HalfTweedieLoss
    sklearn._loss.loss.HalfTweedieLossIdentity
    sklearn._loss.loss.HuberLoss
    sklearn._loss.loss.PinballLoss
    sklearn.base.BaseEstimator
    sklearn.base.BiclusterMixin
    sklearn.base.ClassNamePrefixFeaturesOutMixin
    sklearn.base.ClassifierMixin
    sklearn.base.ClusterMixin
    sklearn.base.DensityMixin
    sklearn.base.MetaEstimatorMixin
    sklearn.base.MultiOutputMixin
    sklearn.base.OneToOneFeatureMixin
    sklearn.base.OutlierMixin
    sklearn.base.RegressorMixin
    sklearn.base.TransformerMixin
    sklearn.base._ClassNamePrefixFeaturesOutMixin
    sklearn.base._OneToOneFeatureMixin
    sklearn.base._UnstableArchMixin
    sklearn.calibration.CalibratedClassifierCV
    sklearn.calibration.CalibrationDisplay
    sklearn.calibration._CalibratedClassifier
    sklearn.calibration._SigmoidCalibration
    sklearn.calibration._TemperatureScaling
    sklearn.callback._base.AutoPropagatedCallback
    sklearn.callback._base.AutoPropagatedCallbackMixin
    sklearn.callback._base.BaseCallback
    sklearn.callback._base.FitCallback
    sklearn.callback._base._BaseCallback
    sklearn.callback._callback_context.CallbackContext
    sklearn.callback._callback_support.CallbackSupportMixin
    sklearn.callback._callback_support.MultiCallback
    sklearn.callback._progressbar.ProgressBar
    sklearn.callback._progressbar.RichTask
    sklearn.callback._scoring_monitor.ScoringMonitorLog
    sklearn.callback._transport.ListenerHandle
    sklearn.cluster._affinity_propagation.AffinityPropagation
    sklearn.cluster._agglomerative.AgglomerativeClustering
    sklearn.cluster._agglomerative.FeatureAgglomeration
    sklearn.cluster._bicluster.BaseSpectral
    sklearn.cluster._bicluster.SpectralBiclustering
    sklearn.cluster._bicluster.SpectralCoclustering
    sklearn.cluster._birch.Birch
    sklearn.cluster._birch._CFNode
    sklearn.cluster._birch._CFSubcluster
    sklearn.cluster._bisect_k_means.BisectingKMeans
    sklearn.cluster._bisect_k_means._BisectingTree
    sklearn.cluster._dbscan.DBSCAN
    sklearn.cluster._feature_agglomeration.AgglomerationTransform
    sklearn.cluster._hdbscan._tree.TreeUnionFind
    sklearn.cluster._hdbscan._tree.__pyx_unpickle_TreeUnionFind
    sklearn.cluster._hdbscan.hdbscan.HDBSCAN
    sklearn.cluster._hierarchical_fast.PytestUnionFind
    sklearn.cluster._hierarchical_fast.UnionFind
    sklearn.cluster._hierarchical_fast.WeightedEdge
    sklearn.cluster._hierarchical_fast.__pyx_unpickle_PytestUnionFind
    sklearn.cluster._hierarchical_fast.__pyx_unpickle_UnionFind
    sklearn.cluster._hierarchical_fast.__pyx_unpickle_WeightedEdge
    sklearn.cluster._kmeans.KMeans
    sklearn.cluster._kmeans.MiniBatchKMeans
    sklearn.cluster._kmeans._BaseKMeans
    sklearn.cluster._mean_shift.MeanShift
    sklearn.cluster._optics.OPTICS
    sklearn.cluster._spectral.SpectralClustering
    sklearn.compose._column_transformer.ColumnTransformer
    sklearn.compose._column_transformer._RemainderColsList
    sklearn.compose._column_transformer.make_column_selector
    sklearn.covariance._elliptic_envelope.EllipticEnvelope
    sklearn.covariance._empirical_covariance.EmpiricalCovariance
    sklearn.covariance._graph_lasso.BaseGraphicalLasso
    sklearn.covariance._graph_lasso.GraphicalLasso
    sklearn.covariance._graph_lasso.GraphicalLassoCV
    sklearn.covariance._graph_lasso._DictWithDeprecatedKeys
    sklearn.covariance._robust_covariance.MinCovDet
    sklearn.covariance._shrunk_covariance.LedoitWolf
    sklearn.covariance._shrunk_covariance.OAS
    sklearn.covariance._shrunk_covariance.ShrunkCovariance
    sklearn.cross_decomposition._pls.CCA
    sklearn.cross_decomposition._pls.PLSCanonical
    sklearn.cross_decomposition._pls.PLSRegression
    sklearn.cross_decomposition._pls.PLSSVD
    sklearn.cross_decomposition._pls._PLS
    sklearn.decomposition._base._BasePCA
    sklearn.decomposition._dict_learning.DictionaryLearning
    sklearn.decomposition._dict_learning.MiniBatchDictionaryLearning
    sklearn.decomposition._dict_learning.SparseCoder
    sklearn.decomposition._dict_learning._BaseSparseCoding
    sklearn.decomposition._factor_analysis.FactorAnalysis
    sklearn.decomposition._fastica.FastICA
    sklearn.decomposition._incremental_pca.IncrementalPCA
    sklearn.decomposition._kernel_pca.KernelPCA
    sklearn.decomposition._lda.LatentDirichletAllocation
    sklearn.decomposition._nmf.MiniBatchNMF
    sklearn.decomposition._nmf.NMF
    sklearn.decomposition._nmf._BaseNMF
    sklearn.decomposition._pca.PCA
    sklearn.decomposition._sparse_pca.MiniBatchSparsePCA
    sklearn.decomposition._sparse_pca.SparsePCA
    sklearn.decomposition._sparse_pca._BaseSparsePCA
    sklearn.decomposition._truncated_svd.TruncatedSVD
    sklearn.discriminant_analysis.DiscriminantAnalysisPredictionMixin
    sklearn.discriminant_analysis.LinearDiscriminantAnalysis
    sklearn.discriminant_analysis.QuadraticDiscriminantAnalysis
    sklearn.dummy.DummyClassifier
    sklearn.dummy.DummyRegressor
    sklearn.ensemble._bagging.BaggingClassifier
    sklearn.ensemble._bagging.BaggingRegressor
    sklearn.ensemble._bagging.BaseBagging
    sklearn.ensemble._base.BaseEnsemble
    sklearn.ensemble._base._BaseHeterogeneousEnsemble
    sklearn.ensemble._forest.BaseForest
    sklearn.ensemble._forest.ExtraTreesClassifier
    sklearn.ensemble._forest.ExtraTreesRegressor
    sklearn.ensemble._forest.ForestClassifier
    sklearn.ensemble._forest.ForestRegressor
    sklearn.ensemble._forest.RandomForestClassifier
    sklearn.ensemble._forest.RandomForestRegressor
    sklearn.ensemble._forest.RandomTreesEmbedding
    sklearn.ensemble._gb.BaseGradientBoosting
    sklearn.ensemble._gb.GradientBoostingClassifier
    sklearn.ensemble._gb.GradientBoostingRegressor
    sklearn.ensemble._gb.VerboseReporter
    sklearn.ensemble._gb_losses.BinomialDeviance
    sklearn.ensemble._gb_losses.ClassificationLossFunction
    sklearn.ensemble._gb_losses.ExponentialLoss
    sklearn.ensemble._gb_losses.HuberLossFunction
    sklearn.ensemble._gb_losses.LeastAbsoluteError
    sklearn.ensemble._gb_losses.LeastSquaresError
    sklearn.ensemble._gb_losses.LossFunction
    sklearn.ensemble._gb_losses.MultinomialDeviance
    sklearn.ensemble._gb_losses.QuantileLossFunction
    sklearn.ensemble._gb_losses.RegressionLossFunction
    sklearn.ensemble._hist_gradient_boosting.binning._BinMapper
    sklearn.ensemble._hist_gradient_boosting.common.MonotonicConstraint
    sklearn.ensemble._hist_gradient_boosting.gradient_boosting.BaseHistGradientBoosting
    sklearn.ensemble._hist_gradient_boosting.gradient_boosting.HistGradientBoostingClassifier
    sklearn.ensemble._hist_gradient_boosting.gradient_boosting.HistGradientBoostingRegressor
    sklearn.ensemble._hist_gradient_boosting.grower.TreeGrower
    sklearn.ensemble._hist_gradient_boosting.grower.TreeNode
    sklearn.ensemble._hist_gradient_boosting.histogram.HistogramBuilder
    sklearn.ensemble._hist_gradient_boosting.histogram.__pyx_unpickle_HistogramBuilder
    sklearn.ensemble._hist_gradient_boosting.loss.BaseLoss
    sklearn.ensemble._hist_gradient_boosting.loss.BinaryCrossEntropy
    sklearn.ensemble._hist_gradient_boosting.loss.CategoricalCrossEntropy
    sklearn.ensemble._hist_gradient_boosting.loss.LeastAbsoluteDeviation
    sklearn.ensemble._hist_gradient_boosting.loss.LeastSquares
    sklearn.ensemble._hist_gradient_boosting.loss.Poisson
    sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor
    sklearn.ensemble._hist_gradient_boosting.splitting.SplitInfo
    sklearn.ensemble._hist_gradient_boosting.splitting.Splitter
    sklearn.ensemble._hist_gradient_boosting.splitting.__pyx_unpickle_Splitter
    sklearn.ensemble._iforest.IsolationForest
    sklearn.ensemble._stacking.StackingClassifier
    sklearn.ensemble._stacking.StackingRegressor
    sklearn.ensemble._stacking._BaseStacking
    sklearn.ensemble._voting.VotingClassifier
    sklearn.ensemble._voting.VotingRegressor
    sklearn.ensemble._voting._BaseVoting
    sklearn.ensemble._weight_boosting.AdaBoostClassifier
    sklearn.ensemble._weight_boosting.AdaBoostRegressor
    sklearn.ensemble._weight_boosting.BaseWeightBoosting
    sklearn.exceptions.ChangedBehaviorWarning
    sklearn.exceptions.ConvergenceWarning
    sklearn.exceptions.DataConversionWarning
    sklearn.exceptions.DataDimensionalityWarning
    sklearn.exceptions.EfficiencyWarning
    sklearn.exceptions.EstimatorCheckFailedWarning
    sklearn.exceptions.FitFailedWarning
    sklearn.exceptions.InconsistentVersionWarning
    sklearn.exceptions.NonBLASDotWarning
    sklearn.exceptions.NotFittedError
    sklearn.exceptions.PositiveSpectrumWarning
    sklearn.exceptions.SkipTestWarning
    sklearn.exceptions.UndefinedMetricWarning
    sklearn.exceptions.UnsetMetadataPassedError
    sklearn.feature_extraction._dict_vectorizer.DictVectorizer
    sklearn.feature_extraction._hash.FeatureHasher
    sklearn.feature_extraction.image.PatchExtractor
    sklearn.feature_extraction.text.CountVectorizer
    sklearn.feature_extraction.text.HashingVectorizer
    sklearn.feature_extraction.text.TfidfTransformer
    sklearn.feature_extraction.text.TfidfVectorizer
    sklearn.feature_extraction.text._VectorizerMixin
    sklearn.feature_selection._base.SelectorMixin
    sklearn.feature_selection._from_model.SelectFromModel
    sklearn.feature_selection._rfe.RFE
    sklearn.feature_selection._rfe.RFECV
    sklearn.feature_selection._sequential.SequentialFeatureSelector
    sklearn.feature_selection._univariate_selection.GenericUnivariateSelect
    sklearn.feature_selection._univariate_selection.SelectFdr
    sklearn.feature_selection._univariate_selection.SelectFpr
    sklearn.feature_selection._univariate_selection.SelectFwe
    sklearn.feature_selection._univariate_selection.SelectKBest
    sklearn.feature_selection._univariate_selection.SelectPercentile
    sklearn.feature_selection._univariate_selection._BaseFilter
    sklearn.feature_selection._variance_threshold.VarianceThreshold
    sklearn.frozen._frozen.FrozenEstimator
    sklearn.gaussian_process._gpc.GaussianProcessClassifier
    sklearn.gaussian_process._gpc._BinaryGaussianProcessClassifierLaplace
    sklearn.gaussian_process._gpr.GaussianProcessRegressor
    sklearn.gaussian_process.kernels.CompoundKernel
    sklearn.gaussian_process.kernels.ConstantKernel
    sklearn.gaussian_process.kernels.DotProduct
    sklearn.gaussian_process.kernels.ExpSineSquared
    sklearn.gaussian_process.kernels.Exponentiation
    sklearn.gaussian_process.kernels.GenericKernelMixin
    sklearn.gaussian_process.kernels.Hyperparameter
    sklearn.gaussian_process.kernels.Kernel
    sklearn.gaussian_process.kernels.KernelOperator
    sklearn.gaussian_process.kernels.Matern
    sklearn.gaussian_process.kernels.NormalizedKernelMixin
    sklearn.gaussian_process.kernels.PairwiseKernel
    sklearn.gaussian_process.kernels.Product
    sklearn.gaussian_process.kernels.RBF
    sklearn.gaussian_process.kernels.RationalQuadratic
    sklearn.gaussian_process.kernels.StationaryKernelMixin
    sklearn.gaussian_process.kernels.Sum
    sklearn.gaussian_process.kernels.WhiteKernel
    sklearn.impute._base.MissingIndicator
    sklearn.impute._base.SimpleImputer
    sklearn.impute._base._BaseImputer
    sklearn.impute._iterative.IterativeImputer
    sklearn.impute._iterative._ImputerTriplet
    sklearn.impute._knn.KNNImputer
    sklearn.inspection._plot.decision_boundary.DecisionBoundaryDisplay
    sklearn.inspection._plot.partial_dependence.PartialDependenceDisplay
    sklearn.isotonic.IsotonicRegression
    sklearn.kernel_approximation.AdditiveChi2Sampler
    sklearn.kernel_approximation.Nystroem
    sklearn.kernel_approximation.PolynomialCountSketch
    sklearn.kernel_approximation.RBFSampler
    sklearn.kernel_approximation.SkewedChi2Sampler
    sklearn.kernel_ridge.KernelRidge
    sklearn.linear_model._base.LinearClassifierMixin
    sklearn.linear_model._base.LinearModel
    sklearn.linear_model._base.LinearRegression
    sklearn.linear_model._base.MultiOutputLinearModel
    sklearn.linear_model._base.SparseCoefMixin
    sklearn.linear_model._bayes.ARDRegression
    sklearn.linear_model._bayes.BayesianRidge
    sklearn.linear_model._coordinate_descent.CD_Algo
    sklearn.linear_model._coordinate_descent.ElasticNet
    sklearn.linear_model._coordinate_descent.ElasticNetCV
    sklearn.linear_model._coordinate_descent.Lasso
    sklearn.linear_model._coordinate_descent.LassoCV
    sklearn.linear_model._coordinate_descent.LinearModelCV
    sklearn.linear_model._coordinate_descent.MultiTaskElasticNet
    sklearn.linear_model._coordinate_descent.MultiTaskElasticNetCV
    sklearn.linear_model._coordinate_descent.MultiTaskLasso
    sklearn.linear_model._coordinate_descent.MultiTaskLassoCV
    sklearn.linear_model._glm._newton_solver.NewtonCDGramSolver
    sklearn.linear_model._glm._newton_solver.NewtonCDSolver
    sklearn.linear_model._glm._newton_solver.NewtonCholeskySolver
    sklearn.linear_model._glm._newton_solver.NewtonSolver
    sklearn.linear_model._glm.glm.GammaRegressor
    sklearn.linear_model._glm.glm.GeneralizedLinearRegressor
    sklearn.linear_model._glm.glm.PoissonRegressor
    sklearn.linear_model._glm.glm.TweedieRegressor
    sklearn.linear_model._glm.glm._GeneralizedLinearRegressor
    sklearn.linear_model._glm.link.BaseLink
    sklearn.linear_model._glm.link.IdentityLink
    sklearn.linear_model._glm.link.LogLink
    sklearn.linear_model._glm.link.LogitLink
    sklearn.linear_model._huber.HuberRegressor
    sklearn.linear_model._least_angle.Lars
    sklearn.linear_model._least_angle.LarsCV
    sklearn.linear_model._least_angle.LassoLars
    sklearn.linear_model._least_angle.LassoLarsCV
    sklearn.linear_model._least_angle.LassoLarsIC
    sklearn.linear_model._linear_loss.LinearModelLoss
    sklearn.linear_model._linear_loss.Multinomial_LDL_Decomposition
    sklearn.linear_model._logistic.LogisticRegression
    sklearn.linear_model._logistic.LogisticRegressionCV
    sklearn.linear_model._logistic._LbfgsCallbackBridge
    sklearn.linear_model._omp.OrthogonalMatchingPursuit
    sklearn.linear_model._omp.OrthogonalMatchingPursuitCV
    sklearn.linear_model._passive_aggressive.PassiveAggressiveClassifier
    sklearn.linear_model._passive_aggressive.PassiveAggressiveRegressor
    sklearn.linear_model._perceptron.Perceptron
    sklearn.linear_model._quantile.QuantileRegressor
    sklearn.linear_model._ransac.RANSACRegressor
    sklearn.linear_model._ridge.Ridge
    sklearn.linear_model._ridge.RidgeCV
    sklearn.linear_model._ridge.RidgeClassifier
    sklearn.linear_model._ridge.RidgeClassifierCV
    sklearn.linear_model._ridge._BaseRidge
    sklearn.linear_model._ridge._BaseRidgeCV
    sklearn.linear_model._ridge._IdentityClassifier
    sklearn.linear_model._ridge._IdentityRegressor
    sklearn.linear_model._ridge._RidgeClassifierMixin
    sklearn.linear_model._ridge._RidgeGCV
    sklearn.linear_model._ridge._SingularMatrixError
    sklearn.linear_model._sag_fast.MultinomialLogLoss32
    sklearn.linear_model._sag_fast.MultinomialLogLoss64
    sklearn.linear_model._sgd_fast.Classification
    sklearn.linear_model._sgd_fast.EpsilonInsensitive
    sklearn.linear_model._sgd_fast.Hinge
    sklearn.linear_model._sgd_fast.Huber
    sklearn.linear_model._sgd_fast.Log
    sklearn.linear_model._sgd_fast.LossFunction
    sklearn.linear_model._sgd_fast.ModifiedHuber
    sklearn.linear_model._sgd_fast.Regression
    sklearn.linear_model._sgd_fast.SquaredEpsilonInsensitive
    sklearn.linear_model._sgd_fast.SquaredHinge
    sklearn.linear_model._sgd_fast.SquaredLoss
    sklearn.linear_model._sgd_fast.__pyx_unpickle_Classification
    sklearn.linear_model._sgd_fast.__pyx_unpickle_LossFunction
    sklearn.linear_model._sgd_fast.__pyx_unpickle_Regression
    sklearn.linear_model._stochastic_gradient.BaseSGD
    sklearn.linear_model._stochastic_gradient.BaseSGDClassifier
    sklearn.linear_model._stochastic_gradient.BaseSGDRegressor
    sklearn.linear_model._stochastic_gradient.SGDClassifier
    sklearn.linear_model._stochastic_gradient.SGDOneClassSVM
    sklearn.linear_model._stochastic_gradient.SGDRegressor
    sklearn.linear_model._stochastic_gradient._ValidationScoreCallback
    sklearn.linear_model._theil_sen.TheilSenRegressor
    sklearn.manifold._classical_mds.ClassicalMDS
    sklearn.manifold._isomap.Isomap
    sklearn.manifold._locally_linear.LocallyLinearEmbedding
    sklearn.manifold._mds.MDS
    sklearn.manifold._spectral_embedding.SpectralEmbedding
    sklearn.manifold._t_sne.TSNE
    sklearn.metrics._dist_metrics.BrayCurtisDistance
    sklearn.metrics._dist_metrics.BrayCurtisDistance32
    sklearn.metrics._dist_metrics.BrayCurtisDistance64
    sklearn.metrics._dist_metrics.CanberraDistance
    sklearn.metrics._dist_metrics.CanberraDistance32
    sklearn.metrics._dist_metrics.CanberraDistance64
    sklearn.metrics._dist_metrics.ChebyshevDistance
    sklearn.metrics._dist_metrics.ChebyshevDistance32
    sklearn.metrics._dist_metrics.ChebyshevDistance64
    sklearn.metrics._dist_metrics.DatasetsPair
    sklearn.metrics._dist_metrics.DenseDenseDatasetsPair
    sklearn.metrics._dist_metrics.DiceDistance
    sklearn.metrics._dist_metrics.DiceDistance32
    sklearn.metrics._dist_metrics.DiceDistance64
    sklearn.metrics._dist_metrics.DistanceMetric
    sklearn.metrics._dist_metrics.DistanceMetric32
    sklearn.metrics._dist_metrics.DistanceMetric64
    sklearn.metrics._dist_metrics.EuclideanDistance
    sklearn.metrics._dist_metrics.EuclideanDistance32
    sklearn.metrics._dist_metrics.EuclideanDistance64
    sklearn.metrics._dist_metrics.HammingDistance
    sklearn.metrics._dist_metrics.HammingDistance32
    sklearn.metrics._dist_metrics.HammingDistance64
    sklearn.metrics._dist_metrics.HaversineDistance
    sklearn.metrics._dist_metrics.HaversineDistance32
    sklearn.metrics._dist_metrics.HaversineDistance64
    sklearn.metrics._dist_metrics.JaccardDistance
    sklearn.metrics._dist_metrics.JaccardDistance32
    sklearn.metrics._dist_metrics.JaccardDistance64
    sklearn.metrics._dist_metrics.KulsinskiDistance
    sklearn.metrics._dist_metrics.KulsinskiDistance32
    sklearn.metrics._dist_metrics.KulsinskiDistance64
    sklearn.metrics._dist_metrics.MahalanobisDistance
    sklearn.metrics._dist_metrics.MahalanobisDistance32
    sklearn.metrics._dist_metrics.MahalanobisDistance64
    sklearn.metrics._dist_metrics.ManhattanDistance
    sklearn.metrics._dist_metrics.ManhattanDistance32
    sklearn.metrics._dist_metrics.ManhattanDistance64
    sklearn.metrics._dist_metrics.MatchingDistance
    sklearn.metrics._dist_metrics.MatchingDistance32
    sklearn.metrics._dist_metrics.MatchingDistance64
    sklearn.metrics._dist_metrics.MinkowskiDistance
    sklearn.metrics._dist_metrics.MinkowskiDistance32
    sklearn.metrics._dist_metrics.MinkowskiDistance64
    sklearn.metrics._dist_metrics.PyFuncDistance
    sklearn.metrics._dist_metrics.PyFuncDistance32
    sklearn.metrics._dist_metrics.PyFuncDistance64
    sklearn.metrics._dist_metrics.RogersTanimotoDistance
    sklearn.metrics._dist_metrics.RogersTanimotoDistance32
    sklearn.metrics._dist_metrics.RogersTanimotoDistance64
    sklearn.metrics._dist_metrics.RussellRaoDistance
    sklearn.metrics._dist_metrics.RussellRaoDistance32
    sklearn.metrics._dist_metrics.RussellRaoDistance64
    sklearn.metrics._dist_metrics.SEuclideanDistance
    sklearn.metrics._dist_metrics.SEuclideanDistance32
    sklearn.metrics._dist_metrics.SEuclideanDistance64
    sklearn.metrics._dist_metrics.SokalMichenerDistance
    sklearn.metrics._dist_metrics.SokalMichenerDistance32
    sklearn.metrics._dist_metrics.SokalMichenerDistance64
    sklearn.metrics._dist_metrics.SokalSneathDistance
    sklearn.metrics._dist_metrics.SokalSneathDistance32
    sklearn.metrics._dist_metrics.SokalSneathDistance64
    sklearn.metrics._dist_metrics.WMinkowskiDistance
    sklearn.metrics._dist_metrics.WMinkowskiDistance32
    sklearn.metrics._dist_metrics.__pyx_unpickle_DatasetsPair
    sklearn.metrics._dist_metrics.__pyx_unpickle_DenseDenseDatasetsPair
    sklearn.metrics._dist_metrics.__pyx_unpickle_DistanceMetric
    sklearn.metrics._pairwise_distances_reduction.FastEuclideanPairwiseDistancesArgKmin
    sklearn.metrics._pairwise_distances_reduction.FastEuclideanPairwiseDistancesRadiusNeighborhood
    sklearn.metrics._pairwise_distances_reduction.GEMMTermComputer
    sklearn.metrics._pairwise_distances_reduction.PairwiseDistancesArgKmin
    sklearn.metrics._pairwise_distances_reduction.PairwiseDistancesRadiusNeighborhood
    sklearn.metrics._pairwise_distances_reduction.PairwiseDistancesReduction
    sklearn.metrics._pairwise_distances_reduction.__pyx_unpickle_GEMMTermComputer
    sklearn.metrics._pairwise_distances_reduction.__pyx_unpickle_PairwiseDistancesReduction
    sklearn.metrics._pairwise_distances_reduction._argkmin.ArgKmin32
    sklearn.metrics._pairwise_distances_reduction._argkmin.ArgKmin64
    sklearn.metrics._pairwise_distances_reduction._argkmin.EuclideanArgKmin32
    sklearn.metrics._pairwise_distances_reduction._argkmin.EuclideanArgKmin64
    sklearn.metrics._pairwise_distances_reduction._argkmin_classmode.ArgKminClassMode32
    sklearn.metrics._pairwise_distances_reduction._argkmin_classmode.ArgKminClassMode64
    sklearn.metrics._pairwise_distances_reduction._base.BaseDistancesReduction32
    sklearn.metrics._pairwise_distances_reduction._base.BaseDistancesReduction64
    sklearn.metrics._pairwise_distances_reduction._base.__pyx_unpickle_BaseDistancesReduction32
    sklearn.metrics._pairwise_distances_reduction._base.__pyx_unpickle_BaseDistancesReduction64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DenseDenseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DenseDenseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DenseSparseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.DenseSparseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.SparseDenseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.SparseDenseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.SparseSparseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.SparseSparseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DenseDenseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DenseDenseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DenseSparseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_DenseSparseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_SparseDenseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_SparseDenseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_SparseSparseDatasetsPair32
    sklearn.metrics._pairwise_distances_reduction._datasets_pair.__pyx_unpickle_SparseSparseDatasetsPair64
    sklearn.metrics._pairwise_distances_reduction._dispatcher.ArgKmin
    sklearn.metrics._pairwise_distances_reduction._dispatcher.ArgKminClassMode
    sklearn.metrics._pairwise_distances_reduction._dispatcher.BaseDistancesReductionDispatcher
    sklearn.metrics._pairwise_distances_reduction._dispatcher.RadiusNeighbors
    sklearn.metrics._pairwise_distances_reduction._dispatcher.RadiusNeighborsClassMode
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.DenseDenseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.DenseDenseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.MiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.MiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.SparseDenseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.SparseDenseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.SparseSparseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.SparseSparseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_DenseDenseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_DenseDenseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_MiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_MiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_SparseDenseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_SparseDenseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_SparseSparseMiddleTermComputer32
    sklearn.metrics._pairwise_distances_reduction._middle_term_computer.__pyx_unpickle_SparseSparseMiddleTermComputer64
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors.EuclideanRadiusNeighbors32
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors.EuclideanRadiusNeighbors64
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors.RadiusNeighbors32
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors.RadiusNeighbors64
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors_classmode.RadiusNeighborsClassMode32
    sklearn.metrics._pairwise_distances_reduction._radius_neighbors_classmode.RadiusNeighborsClassMode64
    sklearn.metrics._plot.confusion_matrix.ConfusionMatrixDisplay
    sklearn.metrics._plot.det_curve.DetCurveDisplay
    sklearn.metrics._plot.precision_recall_curve.PrecisionRecallDisplay
    sklearn.metrics._plot.regression.PredictionErrorDisplay
    sklearn.metrics._plot.roc_curve.RocCurveDisplay
    sklearn.metrics._scorer._DeprecatedScorers
    sklearn.metrics._scorer._MultimetricScorer
    sklearn.metrics._scorer._PassthroughScorer
    sklearn.mixture._base.BaseMixture
    sklearn.mixture._bayesian_mixture.BayesianGaussianMixture
    sklearn.mixture._gaussian_mixture.GaussianMixture
    sklearn.model_selection._classification_threshold.BaseThresholdClassifier
    sklearn.model_selection._classification_threshold.FixedThresholdClassifier
    sklearn.model_selection._classification_threshold.TunedThresholdClassifierCV
    sklearn.model_selection._plot.LearningCurveDisplay
    sklearn.model_selection._plot.ValidationCurveDisplay
    sklearn.model_selection._plot._BaseCurveDisplay
    sklearn.model_selection._search.BaseSearchCV
    sklearn.model_selection._search.GridSearchCV
    sklearn.model_selection._search.ParameterGrid
    sklearn.model_selection._search.ParameterSampler
    sklearn.model_selection._search.RandomizedSearchCV
    sklearn.model_selection._search_successive_halving.BaseSuccessiveHalving
    sklearn.model_selection._search_successive_halving.HalvingGridSearchCV
    sklearn.model_selection._search_successive_halving.HalvingRandomSearchCV
    sklearn.model_selection._search_successive_halving._SubsampleMetaSplitter
    sklearn.model_selection._split.BaseCrossValidator
    sklearn.model_selection._split.BaseShuffleSplit
    sklearn.model_selection._split.GroupKFold
    sklearn.model_selection._split.GroupShuffleSplit
    sklearn.model_selection._split.GroupsConsumerMixin
    sklearn.model_selection._split.KFold
    sklearn.model_selection._split.LeaveOneGroupOut
    sklearn.model_selection._split.LeaveOneOut
    sklearn.model_selection._split.LeavePGroupsOut
    sklearn.model_selection._split.LeavePOut
    sklearn.model_selection._split.PredefinedSplit
    sklearn.model_selection._split.RepeatedKFold
    sklearn.model_selection._split.RepeatedStratifiedKFold
    sklearn.model_selection._split.ShuffleSplit
    sklearn.model_selection._split.StratifiedGroupKFold
    sklearn.model_selection._split.StratifiedKFold
    sklearn.model_selection._split.StratifiedShuffleSplit
    sklearn.model_selection._split.TimeSeriesSplit
    sklearn.model_selection._split._BaseKFold
    sklearn.model_selection._split._CVIterableWrapper
    sklearn.model_selection._split._RepeatedSplits
    sklearn.model_selection._split._UnsupportedGroupCVMixin
    sklearn.multiclass.OneVsOneClassifier
    sklearn.multiclass.OneVsRestClassifier
    sklearn.multiclass.OutputCodeClassifier
    sklearn.multiclass._ConstantPredictor
    sklearn.multioutput.ClassifierChain
    sklearn.multioutput.MultiOutputClassifier
    sklearn.multioutput.MultiOutputRegressor
    sklearn.multioutput.RegressorChain
    sklearn.multioutput._BaseChain
    sklearn.multioutput._MultiOutputEstimator
    sklearn.naive_bayes.BernoulliNB
    sklearn.naive_bayes.CategoricalNB
    sklearn.naive_bayes.ComplementNB
    sklearn.naive_bayes.GaussianNB
    sklearn.naive_bayes.MultinomialNB
    sklearn.naive_bayes._BaseDiscreteNB
    sklearn.naive_bayes._BaseNB
    sklearn.neighbors._ball_tree.BallTree
    sklearn.neighbors._ball_tree.BallTree32
    sklearn.neighbors._ball_tree.BallTree64
    sklearn.neighbors._ball_tree.BinaryTree
    sklearn.neighbors._ball_tree.BinaryTree32
    sklearn.neighbors._ball_tree.BinaryTree64
    sklearn.neighbors._ball_tree.NeighborsHeap
    sklearn.neighbors._ball_tree.NeighborsHeap32
    sklearn.neighbors._ball_tree.NeighborsHeap64
    sklearn.neighbors._ball_tree.NodeHeap
    sklearn.neighbors._base.KNeighborsMixin
    sklearn.neighbors._base.NeighborsBase
    sklearn.neighbors._base.RadiusNeighborsMixin
    sklearn.neighbors._classification.KNeighborsClassifier
    sklearn.neighbors._classification.RadiusNeighborsClassifier
    sklearn.neighbors._distance_metric.DistanceMetric
    sklearn.neighbors._graph.KNeighborsTransformer
    sklearn.neighbors._graph.RadiusNeighborsTransformer
    sklearn.neighbors._kd_tree.BinaryTree
    sklearn.neighbors._kd_tree.BinaryTree32
    sklearn.neighbors._kd_tree.BinaryTree64
    sklearn.neighbors._kd_tree.KDTree
    sklearn.neighbors._kd_tree.KDTree32
    sklearn.neighbors._kd_tree.KDTree64
    sklearn.neighbors._kd_tree.NeighborsHeap
    sklearn.neighbors._kd_tree.NeighborsHeap32
    sklearn.neighbors._kd_tree.NeighborsHeap64
    sklearn.neighbors._kd_tree.NodeHeap
    sklearn.neighbors._kde.KernelDensity
    sklearn.neighbors._lof.LocalOutlierFactor
    sklearn.neighbors._nca.NeighborhoodComponentsAnalysis
    sklearn.neighbors._nearest_centroid.NearestCentroid
    sklearn.neighbors._quad_tree._QuadTree
    sklearn.neighbors._regression.KNeighborsRegressor
    sklearn.neighbors._regression.RadiusNeighborsRegressor
    sklearn.neighbors._unsupervised.NearestNeighbors
    sklearn.neural_network._multilayer_perceptron.BaseMultilayerPerceptron
    sklearn.neural_network._multilayer_perceptron.MLPClassifier
    sklearn.neural_network._multilayer_perceptron.MLPRegressor
    sklearn.neural_network._rbm.BernoulliRBM
    sklearn.neural_network._stochastic_optimizers.AdamOptimizer
    sklearn.neural_network._stochastic_optimizers.BaseOptimizer
    sklearn.neural_network._stochastic_optimizers.SGDOptimizer
    sklearn.pipeline.FeatureUnion
    sklearn.pipeline.Pipeline
    sklearn.preprocessing._data.Binarizer
    sklearn.preprocessing._data.KernelCenterer
    sklearn.preprocessing._data.MaxAbsScaler
    sklearn.preprocessing._data.MinMaxScaler
    sklearn.preprocessing._data.Normalizer
    sklearn.preprocessing._data.PowerTransformer
    sklearn.preprocessing._data.QuantileTransformer
    sklearn.preprocessing._data.RobustScaler
    sklearn.preprocessing._data.StandardScaler
    sklearn.preprocessing._discretization.KBinsDiscretizer
    sklearn.preprocessing._encoders.OneHotEncoder
    sklearn.preprocessing._encoders.OrdinalEncoder
    sklearn.preprocessing._encoders._BaseEncoder
    sklearn.preprocessing._label.LabelBinarizer
    sklearn.preprocessing._label.LabelEncoder
    sklearn.preprocessing._label.MultiLabelBinarizer
    sklearn.preprocessing._polynomial.PolynomialFeatures
    sklearn.preprocessing._polynomial.SplineTransformer
    sklearn.preprocessing._target_encoder.TargetEncoder
    sklearn.random_projection.BaseRandomProjection
    sklearn.random_projection.GaussianRandomProjection
    sklearn.random_projection.SparseRandomProjection
    sklearn.semi_supervised._label_propagation.BaseLabelPropagation
    sklearn.semi_supervised._label_propagation.LabelPropagation
    sklearn.semi_supervised._label_propagation.LabelSpreading
    sklearn.semi_supervised._self_training.SelfTrainingClassifier
    sklearn.svm._base.BaseLibSVM
    sklearn.svm._base.BaseSVC
    sklearn.svm._classes.LinearSVC
    sklearn.svm._classes.LinearSVR
    sklearn.svm._classes.NuSVC
    sklearn.svm._classes.NuSVR
    sklearn.svm._classes.OneClassSVM
    sklearn.svm._classes.SVC
    sklearn.svm._classes.SVR
    sklearn.tree._classes.BaseDecisionTree
    sklearn.tree._classes.DecisionTreeClassifier
    sklearn.tree._classes.DecisionTreeRegressor
    sklearn.tree._classes.ExtraTreeClassifier
    sklearn.tree._classes.ExtraTreeRegressor
    sklearn.tree._criterion.ClassificationCriterion
    sklearn.tree._criterion.Criterion
    sklearn.tree._criterion.Entropy
    sklearn.tree._criterion.FriedmanMSE
    sklearn.tree._criterion.Gini
    sklearn.tree._criterion.MAE
    sklearn.tree._criterion.MSE
    sklearn.tree._criterion.Poisson
    sklearn.tree._criterion.RegressionCriterion
    sklearn.tree._criterion.__pyx_unpickle_Criterion
    sklearn.tree._export.Sentinel
    sklearn.tree._export._BaseTreeExporter
    sklearn.tree._export._DOTTreeExporter
    sklearn.tree._export._MPLTreeExporter
    sklearn.tree._partitioner.DensePartitioner
    sklearn.tree._partitioner.SparsePartitioner
    sklearn.tree._partitioner.__pyx_unpickle_DensePartitioner
    sklearn.tree._partitioner.__pyx_unpickle_SparsePartitioner
    sklearn.tree._reingold_tilford.DrawTree
    sklearn.tree._reingold_tilford.Tree
    sklearn.tree._splitter.BaseDenseSplitter
    sklearn.tree._splitter.BaseSparseSplitter
    sklearn.tree._splitter.BestSparseSplitter
    sklearn.tree._splitter.BestSplitter
    sklearn.tree._splitter.DensePartitioner
    sklearn.tree._splitter.RandomSparseSplitter
    sklearn.tree._splitter.RandomSplitter
    sklearn.tree._splitter.SparsePartitioner
    sklearn.tree._splitter.Splitter
    sklearn.tree._splitter.__pyx_unpickle_DensePartitioner
    sklearn.tree._splitter.__pyx_unpickle_SparsePartitioner
    sklearn.tree._tree.BestFirstTreeBuilder
    sklearn.tree._tree.DepthFirstTreeBuilder
    sklearn.tree._tree.Tree
    sklearn.tree._tree.TreeBuilder
    sklearn.tree._tree._AlphaPruner
    sklearn.tree._tree._CCPPruneController
    sklearn.tree._tree._PathFinder
    sklearn.tree._tree.__pyx_unpickle_TreeBuilder
    sklearn.tree._tree.__pyx_unpickle__CCPPruneController
    sklearn.tree._utils.PriorityHeap
    sklearn.tree._utils.PytestWeightedFenwickTree
    sklearn.tree._utils.Stack
    sklearn.tree._utils.WeightedFenwickTree
    sklearn.tree._utils.WeightedMedianCalculator
    sklearn.tree._utils.WeightedPQueue
    sklearn.utils.Bunch
    sklearn.utils._array_api.NamespaceAndDevice
    sklearn.utils._array_api._ArrayAPIWrapper
    sklearn.utils._array_api._NumPyAPIWrapper
    sklearn.utils._array_api._NumPyApiWrapper
    sklearn.utils._bunch.Bunch
    sklearn.utils._cython_blas.BLAS_Order
    sklearn.utils._cython_blas.BLAS_Trans
    sklearn.utils._encode.MissingValues
    sklearn.utils._encode._NaNCounter
    sklearn.utils._encode._nandict
    sklearn.utils._estimator_html_repr._HTMLDocumentationLinkMixin
    sklearn.utils._estimator_html_repr._IDCounter
    sklearn.utils._estimator_html_repr._VisualBlock
    sklearn.utils._fast_dict.IntFloatDict
    sklearn.utils._fast_dict.__pyx_unpickle_IntFloatDict
    sklearn.utils._isfinite.FiniteStatus
    sklearn.utils._metadata_requests.AutoRequestMixin
    sklearn.utils._metadata_requests.MetadataRequest
    sklearn.utils._metadata_requests.MetadataRouter
    sklearn.utils._metadata_requests.MethodMapping
    sklearn.utils._metadata_requests.MethodMetadataRequest
    sklearn.utils._metadata_requests.MethodPair
    sklearn.utils._metadata_requests.RequestMethod
    sklearn.utils._metadata_requests.RouterMappingPair
    sklearn.utils._metadata_requests._MetadataRequester
    sklearn.utils._metadata_requests._RoutingNotSupportedMixin
    sklearn.utils._param_validation.HasMethods
    sklearn.utils._param_validation.Hidden
    sklearn.utils._param_validation.Interval
    sklearn.utils._param_validation.InvalidParameterError
    sklearn.utils._param_validation.MissingValues
    sklearn.utils._param_validation.Options
    sklearn.utils._param_validation.RealNotInt
    sklearn.utils._param_validation.StrOptions
    sklearn.utils._param_validation._ArrayLikes
    sklearn.utils._param_validation._Booleans
    sklearn.utils._param_validation._CVObjects
    sklearn.utils._param_validation._Callables
    sklearn.utils._param_validation._Constraint
    sklearn.utils._param_validation._InstancesOf
    sklearn.utils._param_validation._IterablesNotString
    sklearn.utils._param_validation._MissingValues
    sklearn.utils._param_validation._NanConstraint
    sklearn.utils._param_validation._NoneConstraint
    sklearn.utils._param_validation._PandasNAConstraint
    sklearn.utils._param_validation._RandomStates
    sklearn.utils._param_validation._SparseMatrices
    sklearn.utils._param_validation._VerboseHelper
    sklearn.utils._plotting._BinaryClassifierCurveDisplayMixin
    sklearn.utils._pprint.KeyValTuple
    sklearn.utils._pprint.KeyValTupleParam
    sklearn.utils._readonly_array_wrapper.ReadonlyArrayWrapper
    sklearn.utils._readonly_array_wrapper.__pyx_unpickle_ReadonlyArrayWrapper
    sklearn.utils._repr_html.base.ReprHTMLMixin
    sklearn.utils._repr_html.base._HTMLDocumentationLinkMixin
    sklearn.utils._repr_html.base._IDCounter
    sklearn.utils._repr_html.estimator._IDCounter
    sklearn.utils._repr_html.estimator._VisualBlock
    sklearn.utils._repr_html.fitted_attributes.AttrsDict
    sklearn.utils._repr_html.params.ParamsDict
    sklearn.utils._seq_dataset.ArrayDataset32
    sklearn.utils._seq_dataset.ArrayDataset64
    sklearn.utils._seq_dataset.CSRDataset32
    sklearn.utils._seq_dataset.CSRDataset64
    sklearn.utils._seq_dataset.SequentialDataset32
    sklearn.utils._seq_dataset.SequentialDataset64
    sklearn.utils._set_output.ContainerAdapterProtocol
    sklearn.utils._set_output.ContainerAdaptersManager
    sklearn.utils._set_output.PandasAdapter
    sklearn.utils._set_output.PolarsAdapter
    sklearn.utils._set_output._SetOutputMixin
    sklearn.utils._tags.ClassifierTags
    sklearn.utils._tags.InputTags
    sklearn.utils._tags.RegressorTags
    sklearn.utils._tags.Tags
    sklearn.utils._tags.TargetTags
    sklearn.utils._tags.TransformerTags
    sklearn.utils._vector_sentinel.StdVectorSentinel
    sklearn.utils._vector_sentinel.StdVectorSentinelFloat64
    sklearn.utils._vector_sentinel.StdVectorSentinelInt32
    sklearn.utils._vector_sentinel.StdVectorSentinelInt64
    sklearn.utils._vector_sentinel.StdVectorSentinelIntP
    sklearn.utils._vector_sentinel.__pyx_unpickle_StdVectorSentinel
    sklearn.utils._vector_sentinel.__pyx_unpickle_StdVectorSentinelFloat64
    sklearn.utils._vector_sentinel.__pyx_unpickle_StdVectorSentinelInt32
    sklearn.utils._vector_sentinel.__pyx_unpickle_StdVectorSentinelInt64
    sklearn.utils._vector_sentinel.__pyx_unpickle_StdVectorSentinelIntP
    sklearn.utils._weight_vector.WeightVector32
    sklearn.utils._weight_vector.WeightVector64
    sklearn.utils.deprecation.deprecated
    sklearn.utils.metaestimators._BaseComposition
    sklearn.utils.optimize._LineSearchError
""".split())
# END GENERATED SAFE CLASSES
# BEGIN GENERATED SAFE FUNCTIONS (hack/safelist/generate.py)
# Module-level functions that the pickles of ordinary scikit-learn estimators name, found in the releases
#   scikit-learn 1.0.2, 1.1.3, 1.2.2, 1.3.2, 1.4.2, 1.5.2, 1.6.1, 1.7.2, 1.8.0, 1.9.1, 1.10.0
# and read by hand in their source (the reasons are in FUNCTIONS of the generator).
# SAFE_FUNCTIONS: a pickle only names them; a call of one is reported. NEWOBJ_FUNCTIONS: a pickle calls them
# with exactly one class; a call with anything else is reported.
# 12 names (9 named, 3 called), SHA-256 of the lines `mode name`, sorted: 836f6b782084b480462fc97b00bf8622ad6a9e261e50e06f4fcf2f920558268b
# records: hack/safelist/records/{sklearn,keras}.jsonl, SHA-256 of the files one after the other: a3bbf803697abb4e6ad42feabe30529521edead770ddca3f2b26d9ea82a2beb8
SAFE_FUNCTIONS = frozenset("""
    numpy.mean
    sklearn.cluster._kmeans._kmeans_single_elkan
    sklearn.cluster._kmeans._kmeans_single_lloyd
    sklearn.feature_selection._mutual_info.mutual_info_classif
    sklearn.feature_selection._mutual_info.mutual_info_regression
    sklearn.feature_selection._univariate_selection.chi2
    sklearn.feature_selection._univariate_selection.f_classif
    sklearn.feature_selection._univariate_selection.f_regression
    sklearn.feature_selection._univariate_selection.r_regression
""".split())
NEWOBJ_FUNCTIONS = frozenset("""
    sklearn.metrics._dist_metrics.newObj
    sklearn.neighbors._ball_tree.newObj
    sklearn.neighbors._kd_tree.newObj
""".split())
# END GENERATED SAFE FUNCTIONS
# What a pickle may name and do nothing with: those functions, and the marker typing.Any, which a saved OmegaConf
# configuration keeps as the declared type of its values. It has no behaviour; a call of it raises.
NAMED_ONLY = SAFE_FUNCTIONS | {"typing.Any"}
for _b in ("set", "frozenset", "slice", "complex", "bytearray", "range", "dict", "list", "tuple", "bytes",
           "int", "float", "str", "bool", "object", "long", "unicode", "xrange"):
    SAFE_EXACT.add("builtins." + _b)
    SAFE_EXACT.add("__builtin__." + _b)

_CLASS = re.compile(r"^[A-Z][A-Za-z0-9]*$")                 # CamelCase class name
_REBUILD = re.compile(r"^(_rebuild_|_reconstruct|__pyx_unpickle|_unpickle_|_new_|__reduce)")
_NP_SCALAR = re.compile(r"^(bool_?|u?int(8|16|32|64|c|p)?|u?long(long)?|float(16|32|64|128)?|"
                        r"complex(64|128|256)?|str_|bytes_|object_|datetime64|timedelta64|void|generic|number)$")
# Packages whose pickles are made of classes and rebuild helpers: a name is
# safe only when it looks like one of those (never a lowercase function).
# torch.float32 and its kind: dtype objects, which a pickle can name but not call.
_TORCH_DTYPE = re.compile(r"^(b?float(16|32|64)|float8_e(4m3fn(uz)?|5m2(fnuz)?|8m0fnu)|float4_e2m1fn_x2|u?int([1-8]|16|32|64)|"
                          r"complex(32|64|128)|qu?int(8|32)|quint(4x2|2x4)|bits(1x8|2x4|4x2|8|16)|"
                          r"half|float|double|short|int|long|bool|cfloat|cdouble|chalf)$")
# torch.per_tensor_affine and its kind: the constants of a quantized tensor's scheme.
_TORCH_QSCHEME = frozenset({"per_tensor_affine", "per_channel_affine", "per_tensor_symmetric", "per_channel_symmetric",
                            "per_channel_affine_float_qparams"})
_CLASS_PACKAGES = ("torch.nn.", "torch.optim.", "torch.distributions.", "torch.ao.nn.", "torch.quantization.",
                   "scipy.sparse.", "scipy.stats.", "pandas.core.", "pandas._libs.",
                   "transformers.", "tokenizers.", "joblib.numpy_pickle", "xgboost.", "lightgbm.",
                   "numpy.random.", "numpy.dtypes",
                   # a transformers TrainingArguments object (training_args.bin) holds these
                   "accelerate.state.", "accelerate.utils.dataclasses.")

# Classes that run a command or a callable, open a connection, or create or
# empty a file when they are built. A module imports them under their own name
# (processing_wav2vec2_with_lm has multiprocessing's Pool), so no package
# makes these names safe, and no unknown package makes them medium.
_ACTING_CLASSES = frozenset({
    "Popen", "Process", "Pool", "ThreadPool", "Thread", "ProcessPoolExecutor", "ThreadPoolExecutor", "Client",
    "Listener", "BaseManager", "SyncManager", "CDLL", "PyDLL", "WinDLL", "OleDLL", "FunctionType", "LambdaType",
    "CodeType", "MethodType", "SandboxedEnvironment", "ImmutableSandboxedEnvironment", "ModuleType", "TemporaryFile",
    "NamedTemporaryFile", "SpooledTemporaryFile", "TemporaryDirectory", "FileIO", "ZipFile", "TarFile", "HTTPServer",
    "BinaryZlibFile", "BinaryGzipFile", "GzipFile", "BZ2File", "LZMAFile", "ThreadingHTTPServer", "TCPServer",
    "UDPServer", "SMTP", "FTP", "Unpickler", "FileHandler",
})
_ACTING_LOWER = frozenset(n.lower() for n in _ACTING_CLASSES)

# What the modules of those packages import from another package or from a
# module on the deny list: a genuine pickle names a class by the module that
# defines it, so under one of them these names are no class of the package.
# Some act when they are built (Repository runs git, ImmutableSandboxedEnvironment
# imports and calls what it is told to, HDFStore can empty a file). Generated
# from several years of releases by borrowed.py.
BORROWED = frozenset("""
    ALL AOBaseConfig APIRoute APOLLOAdamW ASHAScheduler AbstractContextManager AdEMAMix AdaLomo Adam8bit AdamW4bit
    AdamW8bit AdamWScheduleFree AffineQuantizedTensor AffineQuantizer AnyPrecisionAdamW ArffContainerType
    ArffSparseDataType Argument ArgumentDefaultsHelpFormatter ArgumentParser ArgumentTypeError ArrayLike
    ArrayNamespace ArrayType AsyncInferenceClient Audio AudioDecoder AuthenticationError AuxiliaryTrainingWrapper
    Axes BACKENDS BERTEncoder BOOL BZ2File BackendModeType BackendParameters BackwardPrefetch BarColumn
    BarrierTaskContext BaseArgumentTypes BaseCompressor BaseExprVisitor BaseHTTPRequestHandler BaseInfo BaseModel
    BaseTunerLayer BeamSearchDecoderCTC BeautifulSoup BertTokenizerLayer BetterTransformer BinOp BooleanType Builder
    BytePairTokenizer BytesIO CLIP CLIReporter CORSMiddleware CPUOffload CPUOffloadPolicy CRITICAL CSTVisitor
    CSVFormatter CUDAProperties CacheNotFound Callback CalledProcessError Capabilities CatBoostClassifier
    CatBoostRegressor CenterCrop ChainMap ChatCompletion ChatCompletionChunk ChatCompletionMessage
    ChatCompletionMessageToolCall ChatCompletionRequest ChatCompletionStreamOutput Choice ChoiceChunk ChoiceDelta
    ChoiceDeltaToolCall ChunkwiseKernelType ClientError Collater CommitInfo CommitOperationAdd CompileError
    Completion CompletionChoice CompletionCreateParamsBase CompletionCreateParamsStreaming CompletionUsage Compose
    CompressionFormat ConfigDict Configuration Connection Console Constant ContextVar ConversionExtension Counter
    CudaBackend CudaPartitioner Cython DDGS DDP DEBUG DF DTensor DType DTypeKind DTypesAll DTypesAny DTypesBool
    DTypesComplex DTypesIntegral DTypesNumeric DTypesReal DTypesSigned DTypesUnsigned DataFrameFormatter
    DataFrameInfo DataFrameRenderer Decimal Deck DecodeError DeepSpeedConfig DefaultDTypes DefaultLoadPlanner
    DefaultParamsReader DefaultParamsWriter Delayed Dense DetectionCheckpointer DeviceMesh Dict Digraph Discussion
    Div DoctestItem DonutModel DoubleType DownloadKwargs DtypeType DuplicateError ENGINES ERROR EdgeCompileConfig
    EdgeProgramManager EllipsisType English EtreeXMLFormatter ExcelFormatter ExecutorchBackendConfig
    ExecutorchProgramManager ExitStack Expr Extension ExtensionFileLoader F FATAL FFI FPQuantDtype FPQuantLinear
    FPQuantLinearConfig FSDP FSDPModule FSDPShardedGradScaler FSDPv2 FairseqRobertaModel FairseqXmodModel FastAPI
    FastBertTokenizer FasterTransformerRMSNorm Field FileLock Float8LinearConfig FloatArrayFormatter FloatType
    FqnToConfig Fraction FrozenDict FullOptimStateDictConfig FullStateDictConfig FullyShardedDDP
    FullyShardedDataParallel FuncNode FusedAdam FusedLayerNorm FusedProphetNetLayerNorm FusedRMSNorm GGUFReader
    GPTQQuantizer GaLoreAdafactor GaLoreAdamW GaLoreAdamW8bit GatedRepoError GeneratorType GenericAlias GradScaler
    Graph GraphModule GridSpecFromSubplotSpec GrokAdamW GuardOnDataDependentSymNode GzipFile HDFStore
    HFValidationError HQQBaseQuantizeConfig HQQLinear HQQQuantizer HTML HTTPError HTTPException HasFeaturesCol
    HasLabelCol HasPredictionCol HasProbabilityCol HasRawPredictionCol HasShape HasValidationIndicatorCol
    HasWeightCol Headers HfHubHTTPError HuggingFaceStorageReader HuggingFaceStorageWriter HyperBandForBOHB INFINITY
    INFO INT64 IPython Image ImageDraw ImageFont ImageList ImageNetInfo ImageReadMode ImmutableSandboxedEnvironment
    Incomplete InferenceClient InferenceSession InfinityType InputTokensDetails Int4CPULayout Int4WeightOnlyConfig
    IntegerOpsRegistry IntegerType Integral IntegralType InterpolationMode InvalidOperation Iterable IterableDataset
    JSONResponse Join JoinHook Joinable JsonExporterConfig JustFloat JustInt KerasTensor KernelizeFallback Key
    LTokenizer Layer LayerNormalization LinearActivationQuantizedTensor LinkError Lion Live LocalEntryNotFoundError
    Lock Lomo LongType LooseVersion LoraConfig LoraLayer LxmlXMLFormatter MATHOPS METHOD MLReadable MLReader
    MLWritable MLWriter MLXPartitioner MSDA MambaConfigSSM MambaLMHeadModel Markdown MaxNLocator MaxOptimizer MeCab
    MedianStoppingRule MegaEncoderLayer MegatronGPTModel MemoryPlanningPass MemoryPointer MetadataCatalog Metric
    MistralTokenizer MixedPrecision MixedPrecisionPolicy Mock Mode ModelCardData ModelCompressor
    ModelQuantizationConfig ModulesToSaveWrapper MosesPunctNormalizer MusicGen MutableHeaders Mykytea NLPDDPStrategy
    NOTSET Namespace NativeValue NegativeInfinity NegativeInfinityType NeptuneMissingApiTokenException
    NeptuneMissingProjectNameException NestedSequence Node NoneType Normalize NougatModel NpuFusedAdamW Number
    NumpyDocString ONNXProgram ONNXQuantizer OSS OfflineModeIsEnabled OffloadPolicy OrderedDict OriginalMask2Former
    OriginalMaskFormer OriginalOneFormer OutputTokensDetails PARSERS PIL PILImageResampling PILToTensor PRNGKey
    PackageNotFoundError Param ParameterProxy Params ParserError Partial PassResult Path PathLike Pattern PeftConfig
    PeftMixedModel PeftModel PeftType Pep562 PerReplica Phi Pipe Placement PopulationBasedTraining PrettyDict
    PrettyPrinter Program Progress ProgressColumn ProphetNetForConditionalGenerationOld Proxy PurePath
    PushInProgress PythonLexer QLayerNorm QLinear QModuleMixin QuantAttentionFused QuantConfigParser QuantFusedMLP
    QuantizationConfig QuantizationMode QuantizationStatus QuantizedModule Queue RAdamScheduleFree RDD REDUCTIONS
    ROCMProperties RRef Random Real ReasoningEffort ReduceOp RegNet RegNetParams RegNetY128gf RegNetY32gf
    RegNetY64gf RemoteFileMetadata Replicate Repo Repository Request RequestException Resize ResolvedRevision
    ResourceExhaustedError ResourceProfile ResourceProfileBuilder Response ResponseCompletedEvent
    ResponseContentPartAddedEvent ResponseContentPartDoneEvent ResponseCreateParamsStreaming ResponseCreatedEvent
    ResponseError ResponseErrorEvent ResponseFailedEvent ResponseFunctionCallArgumentsDoneEvent
    ResponseFunctionToolCall ResponseInProgressEvent ResponseOutputItemAddedEvent ResponseOutputItemDoneEvent
    ResponseOutputMessage ResponseOutputText ResponseReasoningItem ResponseReasoningTextDeltaEvent
    ResponseReasoningTextDoneEvent ResponseTextDeltaEvent ResponseTextDoneEvent ResponseUsage RotaryEmbeddingFusion
    Run Runtime RuntimeException SGDScheduleFree SIGKILL SINQLinear STDOUT SameFileError ScalarFormatter
    ScaledActivation SchedulerGetCallable SentencePieceProcessor Separator SequenceKernelType SeriesInfo
    SessionOptions SetIndex Shard ShardedDDP ShardedGradScaler ShardedOptimStateDictConfig ShardedStateDictConfig
    ShardingStrategy ShortType ShrinkLongestTrimmer SkipTest Source SparkConf SparkContext SparkFiles SparkSession
    SparsityCompressionConfig SpecialTokenPolicy SpecialTokens StableAdamW StateDictOptions StateDictType
    StepKernelType StreamHandler StreamingMode StreamingResponse StrictDataclassError StringIO Style Styler
    SummaryWriter SupportsArrayNamespace SupportsBufferProtocol TReal TableRenderer Target TaskContext
    TaskResourceRequests Tekkenizer Tempita Template TemplateError Tensor TensorQuantizer Term Terminal256Formatter
    TestCase Text TextColumn ThreadpoolController TimeElapsedColumn TimeRemainingColumn TimeoutExpired ToTensor
    TorchAOBaseTensor TorchFXPythonDecoder Tracer Transcription TranscriptionCreateParamsBase TranscriptionRequest
    TransformGetItemToIndex TransformerSentenceEncoderLayer Translator TuneMetaData TypeConverters TypeIs TypedDict
    URLError UTC UUID UnaryOp UndefinedVariableError UnionType UniqueAllResult UniqueCountsResult
    UniqueInverseResult UnownedMemory UnpicklingError UserDict UserList VQuantLinear ValidationError ValidationMode
    VectorUDT Version VideoDecoder VideoReader Vocab WARN WARNING WQLinear WandbConfigError WavLMConfigOrig
    WavLMOrig WaveformToFbankConverter WeightConversions WeightModeType XLMProphetNetForConditionalGenerationOld
    XNNStaticReshape XNode XnnpackPartitioner YoutubeDL
""".split())

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}
MODELLED_PROTOCOL = 5   # opcodes added by a later protocol are not modelled: fail closed
UNKNOWN = "<unknown>"


DILL_TYPE = "dill._dill._load_type"
DILL_TYPES = frozenset({"set", "frozenset", "slice", "dict", "list", "tuple", "int", "float", "bool", "complex"})


class _Mute:
    """A value on the modelled stack with no text in it; None is any value the
    walk does not follow."""
    __slots__ = ()


_MARK = _Mute()

# torch.storage._load_from_bytes(b) is torch.load(io.BytesIO(b), weights_only=False):
# pickle.dumps of a tensor writes one call per storage. The walk follows a
# call whose single argument is a bytes literal, and the bytes are then read
# as torch.load reads them.
LOADER = "torch.storage._load_from_bytes"
# The six functions of torch/jit/_pickle.py (torch 2.16.0, lines 8 to 38) and no others: a TorchScript archive's pickles
# name these and nothing else from the module, and a name it does not define cannot be loaded.
TORCH_JIT_PICKLE = frozenset({"build_intlist", "build_tensorlist", "build_doublelist", "build_boollist",
                              "build_tensor_from_id", "restore_type_tag"})
TYPE_TAG = "torch.jit._pickle.restore_type_tag"
LOADED = "bytes loaded by " + LOADER
BYTES_OPS = {"BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"}
TORCH_MAGIC = b"\x80\x02\x8a\nl\xfc\x9cF\xf9 j\xa8P\x19."  # the first pickle of torch's legacy format
TORCH_LEGACY_PICKLES = 5  # magic number, protocol, system info, the object, storage keys; raw storage follows
_LOADER_REF = _Mute()  # the loader itself on the modelled stack
_EMPTY = _Mute()       # an empty container no other value refers to, made a _Box when something does
_NUMBERS = _Mute()     # a tuple of values without text
_RAW = _Mute()         # a bytes literal without text, or a tuple of that one literal
_MEMBER = _Mute()      # getattr(Class, NAME) of a class on the safe list: an enum member, as long as nothing calls it

# Text passed to what a pickle calls. A class of an unknown package may run
# the text it is given, so it is lowered to medium only when the text could
# not be a command: one word of letters, digits and ". + : -", as the value of
# an enum, a version or a device is, or the byte order of a numpy type.
_PLAIN = re.compile(r"[\w.+:-]{0,64}\Z|[<>=|]\Z")
# An object as print shows it, with words and numbers only: some metrics are
# pickled with their own printed form as *args, one character each.
_PRINTED = re.compile(r"[A-Z]\w*\([\w=., \[\]]*\)\Z")
# Bytes are text when they hold this much printable ASCII in a row; a digest,
# an id or the bytes of a few floats do not.
_PRINTABLE = re.compile(rb"\A[\t\n\r -~]{1,7}\Z|[\t\n\r -~]{8}")
MAX_SHOWN = 120         # characters of a text kept and shown
MAX_NAME = 4096         # characters of a string that can still be a module or attribute name
MAX_REFS = 16           # names remembered of one argument list; a rebuild helper takes at most eight arguments
# Containers: a pickle fills them from lists or item by item, never from text.
CONTAINERS = {"collections.OrderedDict", "collections.defaultdict", "collections.Counter", "collections.deque"} | {
    f"{m}.{t}" for m in ("builtins", "__builtin__") for t in ("set", "frozenset", "dict", "list", "tuple")}
# Callables of numpy that a genuine pickle gives any text or bytes.
TAKES_TEXT = {"numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar", "numpy.dtype",
              "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer"}
# Safe callables that make text. The walk knows what they return only when
# they are given text it has read. The first group returns bytes: of a
# literal without text, bytes without text.
MAKES_BYTES = {"_codecs.encode"} | {f"{m}.{t}" for m in ("builtins", "__builtin__") for t in ("bytes", "bytearray")}
TEXT_TYPES = {f"numpy.dtypes.{t}" for t in ("StrDType", "BytesDType", "StringDType")}  # their values are text
MAKES_TEXT = MAKES_BYTES | TEXT_TYPES | {"torch.torch_version.TorchVersion"} | {
    f"numpy.{t}" for t in ("str_", "bytes_", "unicode_", "string_")} | {
    f"{m}.{t}" for m in ("builtins", "__builtin__") for t in ("str", "unicode")}
# The numpy types whose values are no text, as numpy.dtype is given them.
_NUMBER_DTYPE = re.compile(r"[<>=|]?([fiubcmMVO]\d+|[?bhilqpBHILQPefdgFDGO])\Z")
# Safe callables that call what they are given. No genuine pickle gives one
# of them to another, which would hide the class that is called.
RECONSTRUCTORS = {"copyreg._reconstructor", "copy_reg._reconstructor"}  # (class, base, value): only the base gets the value
# By the last part of the name: pandas gives _new_Index under several modules.
CALLS_ITS_ARGUMENT = {"_reconstructor", "_rebuild_from_type", "_rebuild_from_type_v2", "_new_Index", "_new_DatetimeIndex",
                      "_new_PeriodIndex", "_new_TimedeltaIndex"}


class _Ref:
    """A global on the modelled stack, by its full name."""
    __slots__ = ("name",)

    def __init__(self, name: str):
        self.name = name


class _Text:
    """A bytes literal, or a string too long to be a name: the text read of
    it, the same once it is encoded as latin1, and the bytes when the walk
    keeps them."""
    __slots__ = ("text", "coded", "data")

    def __init__(self, text: str, data: "bytes | None" = None, coded: "str | None" = None):
        self.text = text
        self.coded = text if coded is None else coded
        self.data = data


class _Box:
    """A value that holds others: a container, an argument tuple, or the
    result of a call. It knows the first command in it at any depth, and what
    to tell when one is added later: the boxes that hold it, and the names of
    the classes it was passed to."""
    __slots__ = ("text", "odd", "refs", "deep", "command", "up", "made", "member", "pair", "tag", "lone")

    def __init__(self, made: tuple = ()):
        self.text = ""      # the first text held directly
        self.odd = ""       # the first text held directly that could be a command
        self.refs = ()      # the globals held directly; for arguments, also what made the objects in them
        self.deep = 0       # 1 when it holds a literal without text, 2 for a container or the result of a call
        self.command = ""   # the first text that could be a command, at any depth
        self.up = None      # a _Box, the name of a class, or a dict with them as keys
        self.made = made    # for a result: the names of what was called
        self.member = False  # holds an enum member (_MEMBER) at any depth
        self.pair = None    # for a tuple of a global and a text: their names
        self.tag = None     # for a tuple of two values the second of which is a text: both
        self.lone = None    # for a tuple of one global: its name

    def tell(self, who: "_Box | str") -> None:
        if self.up is None:
            self.up = who
        elif isinstance(self.up, dict):
            self.up[who] = None
        elif self.up is not who:
            self.up = {self.up: None, who: None}


class _Literal(_Box):
    """The arguments pickle itself gives a callable that makes text: one
    literal (payload, when the walk keeps its bytes), or text and latin1.
    read is whether the literal is text the walk has read. Text before latin1
    is judged as the bytes it becomes; plain is the text as anything but an
    encoder gets it, when only that could be a command."""
    __slots__ = ("payload", "read", "plain")

    def __init__(self):
        super().__init__()
        self.plain = ""


class _Led(_Box):
    """Arguments whose first one is text the walk has read: text is that one."""
    __slots__ = ()


def _text_of(v: "str | _Text") -> str:
    """The text of a literal that code, a shell or a file name could be made
    of, or "". One that holds a NUL is none of these: each refuses it."""
    if isinstance(v, _Text):
        return v.text
    return "" if "\0" in v else v[:MAX_SHOWN]


def _text_in(data: bytes) -> str:
    """The same for a bytes literal, from its first printable text."""
    m = None if b"\0" in data else _PRINTABLE.search(data)
    return data[m.start():m.start() + MAX_SHOWN].decode("latin-1") if m else ""


def _latin1(text: str) -> str:
    """The same for text that is encoded as latin1, the way protocols 0 to 2
    write bytes."""
    try:
        return _text_in(text.encode("latin-1"))
    except UnicodeEncodeError:
        return _text_of(text)  # the call raises


def _rating(full: str, mod: str, attr: str) -> str:
    """How a called global is rated: "dangerous" (reported however it is
    called), "container", "safe" (takes no text but a word), "unknown" (a
    class reported as medium, or a name that the rest of the pickle may show
    to be one), or "" when its text arguments change nothing, as for the
    classes of pandas, some of which are built from text."""
    if is_dangerous(mod, attr):
        return "dangerous"
    if is_safe(mod, attr):
        if full in CONTAINERS:
            return "container"
        return "safe" if mod.split(".")[0] in ("torch", "numpy", "argparse") and full not in TAKES_TEXT else ""
    return "unknown" if unknown_severity(mod, attr, built=True) == "medium" else ""


class Walk:
    """What one walk over pickle bytes found. followed is true when every
    appearance of the loader on the stack ended in a call on a bytes literal;
    those literals are in payloads."""
    __slots__ = ("imports", "error", "payloads", "seen", "called", "kept", "given", "misused", "ratings", "paths", "shown", "built", "unread", "arrays", "members", "member_misused", "torchscript", "types")

    def __init__(self, torchscript: bool = False):
        self.torchscript = torchscript     # the pickle is one that torch.jit.load unpickles in a TorchScript archive
        self.imports: list[str] = []
        self.error: str | None = None
        self.payloads: list[bytes] = []
        self.seen = 0    # times the loader was put on the stack, or called by INST
        self.called = 0  # REDUCE calls of it on a bytes literal
        self.kept = 0    # bytes of literals held for the walk
        self.given: dict[str, str] = {}    # global -> text it was called with that a genuine pickle does not give it
        self.misused: dict[str, str] = {}  # global -> what the pickle does with it that no genuine pickle does, {} for its name
        self.ratings: dict[str, str] = {}  # global -> _rating
        self.shown: dict[str, int] = {}    # global -> times it was put on the stack, or called by INST
        self.built: dict[str, int] = {}    # global -> times NEWOBJ made an object of it
        self.paths: dict[str, str] = {}    # global -> the name looked up in its module, when that is a path (subprocess.Popen)
        self.unread: str | None = None     # why the bytes after a joblib array could not be read
        self.arrays = 0                    # joblib arrays whose bytes were skipped
        self.members: dict[str, int] = {}  # getattr global -> its calls that make an enum member
        self.member_misused = False        # an enum member was called, or given to a call or to BUILD
        self.types = 0                     # calls of DILL_TYPE that give a built-in type of DILL_TYPES

    @property
    def followed(self) -> bool:
        return 0 < self.seen == self.called

    def hold(self, box: _Box, items, encoded: bool = False) -> bool:
        """Adds items to box; whether there was one to remember. encoded is
        whether they are the arguments of an encoder."""
        kept = False
        spelled = len(items) > 2 and all(type(v) is str and len(v) == 1 for v in items) and _PRINTED.match("".join(items))
        for v in items:
            if v is None or type(v) is _Mute:
                box.deep = max(box.deep, 2 if v is _EMPTY or v is _NUMBERS else v is _RAW)
                box.member = box.member or v is _MEMBER
                continue
            kept = True
            if isinstance(v, _Box):
                box.deep = 2
                box.member = box.member or v.member
                if not encoded and isinstance(v, _Literal) and v.plain:
                    v.text, v.odd = v.text or v.plain, v.plain
                    self.learn(v, v.plain)
                if v.command:
                    self.learn(box, v.command)
                elif not box.command:
                    v.tell(box)
            elif isinstance(v, _Ref):
                if len(box.refs) < MAX_REFS and v.name not in box.refs:
                    box.refs += (v.name,)
            elif not box.odd and (text := _text_of(v)):
                box.text = box.text or text
                if not spelled and not _PLAIN.match(text):
                    box.odd = text
                    self.learn(box, text)
        return kept

    def learn(self, box: _Box, command: str) -> None:
        """Records that box holds command, in every box it is in and for every
        class one of them was passed to."""
        todo: list = [box]
        while todo:
            b = todo.pop()
            if isinstance(b, str):
                self.given.setdefault(b, command)
            elif not b.command:
                b.command = command
                if b.up is not None:
                    todo += b.up if isinstance(b.up, dict) else (b.up,)
                    b.up = None

    def arguments(self, items: list) -> "_Box | _Mute | None":
        """The argument tuple of items."""
        literal, plain = len(items) == 1 and (items[0] is _RAW or isinstance(items[0], (str, _Text))), ""
        if len(items) == 2 and items[1] in ("latin1", "latin-1") and isinstance(items[0], (str, _Text)):
            literal, plain = True, _text_of(items[0])
            items = [_Text(items[0].coded if isinstance(items[0], _Text) else _latin1(items[0])), items[1]]
        led = isinstance(items[0], (str, _Text)) and _text_of(items[0]) != "" if items else False
        box = _Literal() if literal else _Led() if led else _Box()
        if literal:
            box.read = led
        if not self.hold(box, items) and not box.member:
            return _RAW if literal else _NUMBERS if items else None
        if plain and not box.odd and not _PLAIN.match(plain):
            box.plain = plain
        for v in items:
            if isinstance(v, _Box) and v.made:
                box.refs += tuple(n for n in v.made if n not in box.refs and self.rating(n) == "unknown")[:MAX_REFS - len(box.refs)]
        return box

    def call(self, func, *args) -> _Box:
        """Records a call of func on the argument values args, as the result
        it leaves on the stack."""
        if func is _MEMBER or any(a is _MEMBER or isinstance(a, _Box) and a.member for a in args):
            self.member_misused = True
        if isinstance(func, _Box):
            for name in func.made:
                self.misused[name] = "calls an object made by {}"
        names = (func.name,) if isinstance(func, _Ref) else ()
        self.function_use(func, args)
        unread = [n for n in names if n in TEXT_TYPES or n in MAKES_TEXT and not all(
            a is None or (a.read or n in MAKES_BYTES if isinstance(a, _Literal) else a is _RAW and n in MAKES_BYTES) for a in args)]
        unread += [n for n in names if n == "numpy.dtype"
                   and not (isinstance(args[0], (_Led, _Literal)) and _NUMBER_DTYPE.match(args[0].text))]
        args = [a for a in args if isinstance(a, _Box)]
        out = _Box(names)
        if any(self.rating(name) != "unknown" and name not in CONTAINERS for name in names):
            # A rebuild helper makes an object of the classes it is given.
            for a in args:
                given = a.refs[1:] if names[0] in RECONSTRUCTORS and len(a.refs) > 1 else a.refs
                unread += [n for n in given if n in MAKES_TEXT and a.deep > (n in MAKES_BYTES)]
                names += given
                if self.rating(out.made[0]) == "dangerous":
                    continue  # getattr(cls, name) is no object of cls
                out.made += a.refs
                for ref in a.refs:
                    if ref.rpartition(".")[2] in CALLS_ITS_ARGUMENT:
                        self.misused[ref] = "passes {} to another rebuild helper"
        self.hold(out, args, encoded=bool(names) and names[0] in MAKES_BYTES)
        if unread:
            self.learn(out, f"(text made by {unread[0]})")
        for name in dict.fromkeys(names):
            for a in args:
                self.pass_to(name, a)
        return out

    def function_use(self, func, args: tuple) -> None:
        """Records what a pickle does that no genuine one does with a name of NAMED_ONLY or NEWOBJ_FUNCTIONS:
        calls one that is only kept as a value, calls the helper that makes an instance with anything but
        one class of the safe list, or hands a function to a call."""
        if isinstance(func, _Ref):
            if func.name in NAMED_ONLY:
                self.misused[func.name] = "calls {}, which genuine pickles only name"
            elif func.name in NEWOBJ_FUNCTIONS and not (len(args) == 1 and isinstance(args[0], _Box) and self.is_class(args[0].lone)):
                self.misused[func.name] = "calls {} with something other than one class of the safe list"
        for a in args:
            if isinstance(a, _Box):
                for name in a.refs:
                    if name in NAMED_ONLY or name in NEWOBJ_FUNCTIONS:
                        self.misused[name] = "hands {} to a call"

    def function_made(self, func: "_Ref") -> None:
        """NEWOBJ and NEWOBJ_EX make an object of a class; a name of the lists is not one that has objects."""
        if func.name in NAMED_ONLY or func.name in NEWOBJ_FUNCTIONS:
            self.misused[func.name] = "makes an object of {}, which genuine pickles only name"

    def is_class(self, full: "str | None") -> bool:
        """Whether the global is a class of the safe list that is not denied."""
        if full is None:
            return False
        mod, name = self.split(full)
        return _is_class(name) and is_safe(mod, name) and not is_dangerous(mod, name)

    def add(self, into, items):
        """Records that items are added to the value into, with append, extend,
        update or an assignment; the value then."""
        if into is _EMPTY:
            box = _Box()
            return box if self.hold(box, items) or box.member else _EMPTY
        if isinstance(into, _Ref):
            self.misused[into.name] = "adds items to {} itself"
        elif isinstance(into, _Box):
            self.hold(into, items)
            for name in into.made:
                if name in MAKES_TEXT:
                    self.learn(into, f"(text made by {name})")
        return into if isinstance(into, (_Box, _Ref)) else None

    def pass_to(self, name: str, box: _Box) -> None:
        """Records that the global name was passed what box holds."""
        rating = self.rating(name)
        if rating in ("", "dangerous") or name in self.given:
            return
        if rating == "unknown" and not box.command:
            box.tell(name)  # what box gets later reaches the object too
        elif text := box.command if rating == "unknown" else box.text if rating == "container" else box.odd:
            self.given[name] = text

    def rating(self, name: str) -> str:
        if name not in self.ratings:
            self.ratings[name] = _rating(name, *self.split(name))
        return self.ratings[name]

    def found(self, mod: str, attr: str) -> str:
        """Records an import; its full name."""
        full = f"{mod if len(mod) <= MAX_NAME else UNKNOWN}.{attr if len(attr) <= MAX_NAME else UNKNOWN}"
        self.imports.append(full)
        self.shown[full] = self.shown.get(full, 0) + 1
        # One full name can be split in several ways (a.b and C.D, a and b.C.D).
        # The shorter the module, the more of the name is a path, and the worse
        # it is judged, so that reading stays.
        if "." in attr and len(self.paths.get(full, "")) < len(attr) <= MAX_NAME:
            self.paths[full] = attr
        return full

    def enum_member(self, func, args) -> bool:
        """Whether this call is getattr(Class, NAME) with a class of the safe
        list and a plain name that is not private: how Python 3.12 pickles an
        enum member (protocols below 3 write __builtin__), or a pair of KEPT_METHODS. Its result is data
        while nothing calls it or gives it to a call."""
        if not (isinstance(func, _Ref) and func.name in GETATTRS and isinstance(args, _Box) and args.pair):
            return False
        cls, attr = args.pair
        mod, name = self.split(cls)
        if args.pair in KEPT_METHODS:
            self.members[func.name] = self.members.get(func.name, 0) + 1
            return True
        if not (_MEMBER_NAME.match(attr) and _is_class(name) and is_safe(mod, name) and not is_dangerous(mod, name)):
            return False
        self.members[func.name] = self.members.get(func.name, 0) + 1
        return True

    def type_tag(self, func, args) -> bool:
        """Whether this call is restore_type_tag(value, type) as torch.jit.save writes it for a list or a dict: in a pickle
        of a TorchScript archive that torch.jit.load unpickles (torchscript_pickles), on a container the pickle built, with
        a text that is a type of the strict grammar of torchscript_type. Read in torch 2.16.0: the writer is
        torch/csrc/jit/serialization/pickler.cpp lines 621 to 653 (the global, the container, the type printed by
        annotation_str, TUPLE2, REDUCE); the loader is unpickler.cpp lines 733 to 757, which hands the text to TorchScript's
        own type parser (import_source.cpp line 806, script_type_parser.cpp line 320: it parses a type expression and
        evaluates none), then takes it only for a list or a dict (unpickler.cpp lines 193 to 205); Python's function
        returns the value (torch/jit/_pickle.py line 34), and torch.load of 2.16.0 refuses a TorchScript archive
        (serialization.py line 1573). The call is then the value itself. Any other call of the name is given its text
        as before."""
        if not (self.torchscript and isinstance(func, _Ref) and func.name == TYPE_TAG and isinstance(args, _Box) and args.tag):
            return False
        value, text = args.tag
        return ((value is _EMPTY or type(value) is _Box and not value.member and not value.made)
                and torchscript_type(text))

    def dill_type(self, func, args) -> "_Ref | None":
        """The built-in type that this call of dill gives, when it is `dill._dill._load_type(name)` with a name of
        DILL_TYPES alone: dill writes a type it does not name by its module this way, and the function only looks the
        name up in dill's own table. The call is then that type, and what the pickle does with it is judged as if the
        pickle had named it. Any other name (the table also holds the types of code and functions) stays critical."""
        if not (isinstance(func, _Ref) and func.name == DILL_TYPE and isinstance(args, _Literal) and args.text in DILL_TYPES):
            return None
        self.types += 1
        return _Ref("builtins." + args.text)

    def only_types(self, full: str) -> bool:
        """Whether all the pickle does with DILL_TYPE is look up types of DILL_TYPES."""
        return full == DILL_TYPE and not self.error and not self.unread and 0 < self.shown.get(full, 0) == self.types

    def only_members(self, full: str) -> bool:
        """Whether all the pickle does with getattr is make enum members of
        classes on the safe list, and never calls one."""
        return (full in GETATTRS and not self.error and not self.unread and not self.member_misused
                and 0 < self.shown.get(full, 0) == self.members.get(full, 0))

    def only_built(self, full: str) -> bool:
        """Whether all the pickle does with the global is make objects of it
        with NEWOBJ, which the unpickler refuses for anything but a class."""
        return not self.error and 0 < self.shown.get(full, 0) == self.built.get(full, 0)

    def split(self, full: str) -> tuple[str, str]:
        """The module and the name of an import. The name may be a path."""
        if full in self.paths:
            return full[:-len(self.paths[full]) - 1], self.paths[full]
        return split(full)


GETATTRS = frozenset({"builtins.getattr", "__builtin__.getattr"})
# The method that a YOLO pose model keeps as an attribute, under both module names of the class.
KEPT_METHODS = frozenset({("ultralytics.nn.modules.head.Detect", "forward"), ("ultralytics.nn.modules.Detect", "forward")})
_MEMBER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")


def is_dangerous(module: str, name: str) -> bool:
    """Whether the deny list names this import. A name that is a path goes
    through what the module holds, so a denied module is reached under its own
    name from any module that imports it (x.subprocess.Popen)."""
    *inner, last = name.split(".")
    if not inner:
        return _denied(module, name)
    if _denied(f"{module}.{'.'.join(inner)}", last):
        return True
    return any(names == "*" or any(fnmatch.fnmatchcase(last, n) for n in names)
               for i in range(len(inner)) for j in range(i + 1, i + _DENIED_DEPTH + 1)
               if (names := DANGEROUS.get(".".join(inner[i:j]))))


_DENIED_DEPTH = max(m.count(".") + 1 for m in DANGEROUS)


def _denied(module: str, name: str) -> bool:
    for mod, names in DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            if names == "*" or any(fnmatch.fnmatchcase(name, n) for n in names):
                return True
    return False


# Packages every loader's machine has: the standard library (with the names
# Python 2 pickles use) and the ML packages. An unknown import under one of
# them stays high, because the published scanner bypasses are functions and
# classes of these packages that no list had named yet.
_STDLIB = getattr(sys, "stdlib_module_names", None)  # Python 3.10 and later
_COMMON_PACKAGES = frozenset(_STDLIB or ()) - {"__main__"} | {
    "__builtin__", "copy_reg", "commands", "urllib2", "httplib", "cPickle", "Queue", "thread", "exceptions",
    "torch", "torchvision", "torchaudio", "numpy", "pandas", "sklearn", "scipy", "transformers", "tokenizers",
    "joblib", "xgboost", "lightgbm", "accelerate", "tensorflow", "keras", "jax", "flax", "onnx", "onnxruntime",
    "safetensors", "huggingface_hub", "datasets", "diffusers", "peft", "PIL", "cv2", "setuptools", "pkg_resources",
}


def unknown_severity(module: str, name: str, built: bool = False) -> str:
    """Severity of an import on neither list. High, which fails the default
    gate, unless it is a class of a package outside _COMMON_PACKAGES: a
    publisher's own training code leaves such classes in training_args.bin,
    and loading one runs code only where that package is installed. That
    case is medium: reported, below the gate. A name is a class when it reads
    as one, or when built says that the pickle only makes objects of it."""
    if _STDLIB is None or UNKNOWN in (module, name):
        return "high"  # without the list of standard modules, or the module's name, nothing is lowered
    if module.split(".")[0] in _COMMON_PACKAGES or not (
            _is_class(name) or built and name.rpartition(".")[2].lower() not in _ACTING_LOWER):
        return "high"
    return "medium"


def _is_class(name: str) -> bool:
    """Whether name reads as a class, or as one inside another
    (Outer.Inner), and not as one that acts when it is built."""
    path = name.split(".")
    return all(_CLASS.match(p) for p in path) and path[-1] not in _ACTING_CLASSES


def is_safe(module: str, name: str) -> bool:
    full = f"{module}.{name}"
    if full in SAFE_EXACT or full in SAFE_CLASSES or full in NAMED_ONLY or full in NEWOBJ_FUNCTIONS:
        return True
    ours = _in_class_packages(module) and BORROWED.isdisjoint(name.split("."))
    outer, _, last = name.rpartition(".")
    if outer:  # a path: a class inside a class, or a rebuild helper of one, and nothing else
        return ours and _is_class(outer) and (_is_class(name) or _REBUILD.match(last) is not None)
    if module == "numpy" and _NP_SCALAR.match(name):
        return True
    if module == "torch" and (name.endswith("Storage") or name.endswith("Tensor") or _TORCH_DTYPE.match(name)
                              or name in _TORCH_QSCHEME):
        return True
    if module in ("torch._utils", "torch._tensor") and name.startswith("_rebuild_"):
        return True
    if module == "torch.jit._pickle" and name in TORCH_JIT_PICKLE:
        return True
    if ours:
        if _is_class(name) or _REBUILD.match(name):
            return True
        if module.startswith("scipy.sparse") and name.endswith(("_matrix", "_array")):
            return True
    return False


def _in_class_packages(module: str) -> bool:
    return any((module + ".").startswith(p) or module == p for p in _CLASS_PACKAGES)


def _top(stack: list):
    """The value on top, for the memo or a second use: two names may now fill
    one container, so an empty one becomes a _Box."""
    if stack and stack[-1] is _EMPTY:
        stack[-1] = _Box()
    return stack[-1] if stack and stack[-1] is not _MARK else None


def _pop(stack: list):
    # Real unpicklers never pop through a MARK for a value; underflow (which
    # they reject) yields an unknown value so the walk goes on looking.
    return stack.pop() if stack and stack[-1] is not _MARK else None


def _effect(op) -> tuple[bool, int, tuple]:
    """(pops to a MARK, values popped below it or in all, values pushed) from
    the opcode's documented stack effect (pickletools stack_before/after)."""
    before, mark = op.stack_before, pickletools.markobject
    return (mark in before, before.index(mark) if mark in before else len(before),
            tuple(_MARK if s is mark else None for s in op.stack_after))


_EFFECTS = {op.name: _effect(op) for op in pickletools.opcodes}


def _above_mark(stack: list) -> list:
    """Pops everything above the topmost MARK, and the MARK; the values in
    the order they were pushed."""
    i = len(stack)
    while i and stack[i - 1] is not _MARK:
        i -= 1
    items = stack[i:]
    del stack[max(i - 1, 0):]
    return items


def _stack_effect(stack: list, op, fill=None) -> None:
    """Applies the opcode's documented effect; the values it pushes are fill."""
    to_mark, values, pushed = _EFFECTS.get(op.name) or _effect(op)
    if to_mark:
        while stack and stack.pop() is not _MARK:  # everything above the topmost MARK, and the MARK
            pass
    for _ in range(values):  # with a MARK: the items below it (APPENDS, SETITEMS)
        _pop(stack)
    stack.extend(pushed if fill is None else [fill if s is None else s for s in pushed])


def _read_number_line(f, long: bool = False):
    """An INT or LONG argument as the unpickler reads it. pickle.loads parses
    base 0 (0x10, 0o17, 0b1); pickletools parses base 10 and raises, so a walk
    on pickletools alone stopped where loading goes on (ParserParityTest)."""
    s = pickletools.read_stringnl(f, decode=False, stripquotes=False)
    if long and s.endswith(b"L"):
        s = s[:-1]
    if not long and s in (b"00", b"01"):
        return s == b"01"
    try:
        return int(s)
    except ValueError:
        return int(s, 0)


_READERS = {"decimalnl_short": _read_number_line, "decimalnl_long": lambda f: _read_number_line(f, True)}


def genops(stream):
    """pickletools.genops, with the unpickler's reading of INT and LONG."""
    while True:
        pos = stream.tell()
        code = stream.read(1)
        op = pickletools.code2op.get(code.decode("latin-1"))
        if op is None:
            raise ValueError(f"at position {pos}, opcode {code!r} unknown" if code
                             else "pickle exhausted before seeing STOP")
        arg = None if op.arg is None else _READERS.get(op.arg.name, op.arg.reader)(stream)
        yield op, arg, pos
        if code == b".":
            return


# --- NumPy arrays in the middle of a joblib pickle ----------------------------
#
# joblib.dump writes a NumPy array as a NumpyArrayWrapper in the pickle and the
# bytes of the array straight after it, in the file and not in a pickle opcode.
# On BUILD of a wrapper its unpickler reads those bytes, one byte of padding
# length and that many bytes of padding when numpy_array_alignment_bytes is
# set, then count * itemsize bytes (or, for a dtype with objects, a pickle read
# by pickle.load), and goes on with the opcodes after them, on the same stack
# and memo. The walk follows that, and where it cannot tell where the opcodes
# go on, it reports the rest of the file as not read.
JOBLIB_WRAPPER = "joblib.numpy_pickle.NumpyArrayWrapper"
JOBLIB_ALIGNMENT = "numpy_array_alignment_bytes"
_WRAPPER_ARGS = ("subclass", "shape", "order", "dtype", "allow_mmap", JOBLIB_ALIGNMENT)  # of its constructor, in order
MAX_VALUES = 4096  # items of a tuple or dict whose values are read exactly
MAX_DTYPE_DEPTH = 8
_DTYPE_SPEC = re.compile(r"([biufcSUVMmO])(\d+)\Z")
_ITEM_SIZES = {"b": (1,), "i": (1, 2, 4, 8), "u": (1, 2, 4, 8), "f": (2, 4, 8, 16), "c": (8, 16, 32),
               "M": (8,), "m": (8,), "O": (8,)}
_BYTE_ORDERS = ("<", ">", "|", "=")
MAX_ITEM_SIZE = 1 << 31


class _Unread(Exception):
    """The walk cannot tell where the bytes that the loader reads go on."""


class _Dict(dict):
    """A dict of the exact model; big when it has more items than the model
    keeps or a key it cannot tell from another."""
    __slots__ = ("big",)


def _new_dict() -> _Dict:
    d = _Dict()
    d.big = False
    return d


OPAQUE = _Mute()  # a value the exact model does not follow
_UNSET = _Mute()


class _Obj:
    """What a pickle makes by calling a class: a numpy dtype or a joblib array
    wrapper are read from it, any other is not. attrs are the attributes that
    a wrapper has; bad says that they are not known."""
    __slots__ = ("cls", "args", "attrs", "state", "bad", "info")

    def __init__(self, cls: str, args, new: bool):
        self.cls, self.args, self.state, self.bad, self.info, self.attrs = cls, args, None, False, _UNSET, None
        if cls == JOBLIB_WRAPPER:
            self.attrs = {}
            if not new:  # its constructor; NEWOBJ does not call it
                if type(args) is tuple and len(args) == len(_WRAPPER_ARGS):
                    self.attrs.update(zip(_WRAPPER_ARGS, args))
                else:  # the default of the alignment depends on the version of joblib
                    self.bad = True

    def build(self, state) -> None:
        """BUILD: for a wrapper, the way the unpickler sets attributes."""
        if self.cls != JOBLIB_WRAPPER:
            self.bad = self.state is not None  # a second state is not followed
            self.state = state
            return
        slots = None
        if type(state) is tuple and len(state) == 2:
            state, slots = state
        for part in (state, slots):
            if not part:
                continue
            if type(part) is _Dict and not part.big:
                self.attrs.update(part)
            else:
                self.bad = True


_PLAIN_KEYS = (str, int, bool, type(None), tuple)  # keys the exact model equates: no other value is a str


def _dict_set(d, items: list) -> None:
    """Sets the items (key, value, key, value ...) in d, an exact dict."""
    if type(d) is not _Dict:
        return
    if d.big or len(d) + len(items) // 2 > MAX_VALUES:
        d.big = True
        return
    try:
        for i in range(0, len(items) - 1, 2):
            if type(items[i]) not in _PLAIN_KEYS:  # a call or a global may make the text of a key that it replaces
                d.big = True
            d[items[i]] = items[i + 1]
    except TypeError:
        d.big = True


def _v_push(value):
    return lambda v, arg: v.stack.append(value)


def _v_text(v: "_Values", arg) -> None:
    text = arg.decode("latin-1") if isinstance(arg, bytes) else arg
    v.stack.append(text if isinstance(text, str) and len(text) <= MAX_NAME else OPAQUE)


def _v_tuple(n: int):
    def make(v: "_Values", arg) -> None:
        v.stack.append(tuple([_pop(v.stack) for _ in range(n)][::-1]))
    return make


def _v_tuple_mark(v: "_Values", arg) -> None:
    items = _above_mark(v.stack)
    v.stack.append(tuple(items) if len(items) <= MAX_VALUES else OPAQUE)


def _v_dict_mark(v: "_Values", arg) -> None:
    d = _new_dict()
    _dict_set(d, _above_mark(v.stack))
    v.stack.append(d)


def _v_setitems(v: "_Values", arg) -> None:
    items = _above_mark(v.stack)
    d = _pop(v.stack)
    _dict_set(d, items)
    v.stack.append(d if type(d) is _Dict else OPAQUE)


def _v_setitem(v: "_Values", arg) -> None:
    value, key = _pop(v.stack), _pop(v.stack)
    d = _pop(v.stack)
    _dict_set(d, [key, value])
    v.stack.append(d if type(d) is _Dict else OPAQUE)


def _v_memoize(v: "_Values", arg) -> None:
    v.memo[len(v.memo)] = v.stack[-1] if v.stack and v.stack[-1] is not _MARK else OPAQUE


def _v_put(v: "_Values", arg) -> None:
    v.memo[int(arg)] = v.stack[-1] if v.stack and v.stack[-1] is not _MARK else OPAQUE


def _v_get(v: "_Values", arg) -> None:
    v.stack.append(v.memo.get(int(arg), OPAQUE))


def _v_dup(v: "_Values", arg) -> None:
    v.stack.append(v.stack[-1] if v.stack and v.stack[-1] is not _MARK else OPAQUE)


def _v_pop(v: "_Values", arg) -> None:
    if v.stack:
        v.stack.pop()


def _v_global(v: "_Values", arg) -> None:
    mod, _, attr = str(arg).partition(" ")
    v.stack.append(_Ref(f"{mod}.{attr}") if len(mod) <= MAX_NAME and len(attr) <= MAX_NAME else OPAQUE)


def _v_stack_global(v: "_Values", arg) -> None:
    attr, mod = _pop(v.stack), _pop(v.stack)
    ok = isinstance(mod, str) and isinstance(attr, str) and len(mod) <= MAX_NAME and len(attr) <= MAX_NAME
    v.stack.append(_Ref(f"{mod}.{attr}") if ok else OPAQUE)


def _v_inst(v: "_Values", arg) -> None:
    args = _above_mark(v.stack)
    mod, _, attr = str(arg).partition(" ")
    v.stack.append(_Obj(f"{mod}.{attr}", tuple(args), False) if len(args) <= MAX_VALUES else OPAQUE)


def _v_obj(v: "_Values", arg) -> None:
    args = _above_mark(v.stack)
    v.stack.append(_Obj(args[0].name, tuple(args[1:]), False) if args and isinstance(args[0], _Ref) else OPAQUE)


def _v_reduce(v: "_Values", arg) -> None:
    args, func = _pop(v.stack), _pop(v.stack)
    v.stack.append(_Obj(func.name, args, False) if isinstance(func, _Ref) else OPAQUE)


def _v_newobj(v: "_Values", arg) -> None:
    args, cls = _pop(v.stack), _pop(v.stack)
    v.stack.append(_Obj(cls.name, args, True) if isinstance(cls, _Ref) else OPAQUE)


def _v_newobj_ex(v: "_Values", arg) -> None:
    kwargs, args, cls = _pop(v.stack), _pop(v.stack), _pop(v.stack)
    if not (type(kwargs) is _Dict and not kwargs and not kwargs.big):
        args = OPAQUE  # a call with keywords is not followed
    v.stack.append(_Obj(cls.name, args, True) if isinstance(cls, _Ref) else OPAQUE)


def _v_build(v: "_Values", arg) -> None:
    state, obj = _pop(v.stack), _pop(v.stack)
    if isinstance(obj, _Obj):
        obj.build(state)
        if obj.cls == JOBLIB_WRAPPER:
            v.wrapper = obj
            obj = OPAQUE  # joblib puts the array in its place
    v.stack.append(obj)


_VALUE_OPS = {
    "NONE": _v_push(None), "NEWTRUE": _v_push(True), "NEWFALSE": _v_push(False), "EMPTY_TUPLE": _v_push(()),
    "EMPTY_DICT": lambda v, arg: v.stack.append(_new_dict()),
    "TUPLE1": _v_tuple(1), "TUPLE2": _v_tuple(2), "TUPLE3": _v_tuple(3), "TUPLE": _v_tuple_mark,
    "DICT": _v_dict_mark, "SETITEMS": _v_setitems, "SETITEM": _v_setitem,
    "MEMOIZE": _v_memoize, "PUT": _v_put, "BINPUT": _v_put, "LONG_BINPUT": _v_put,
    "GET": _v_get, "BINGET": _v_get, "LONG_BINGET": _v_get, "DUP": _v_dup, "POP": _v_pop,
    "GLOBAL": _v_global, "STACK_GLOBAL": _v_stack_global, "INST": _v_inst, "OBJ": _v_obj,
    "REDUCE": _v_reduce, "NEWOBJ": _v_newobj, "NEWOBJ_EX": _v_newobj_ex, "BUILD": _v_build,
    **{n: (lambda v, arg: v.stack.append(arg)) for n in ("INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4")},
    **{n: _v_text for n in STRING_OPS},
}


class _Values:
    """The values of a pickle as the unpickler holds them, for the few that
    the size of a joblib array depends on: numbers, text, tuples, dicts and
    the calls that make a numpy dtype or a wrapper. Any other value is
    OPAQUE. wrapper is the wrapper that the last step was the BUILD of."""
    __slots__ = ("stack", "memo", "wrapper")

    def __init__(self):
        self.stack: list = []
        self.memo: dict = {}
        self.wrapper = None

    def step(self, op, arg) -> None:
        handler = _VALUE_OPS.get(op.name)
        if handler is None:
            _stack_effect(self.stack, op, OPAQUE)
        else:
            handler(self, arg)


def _dtype_extent(d, depth: int = 0) -> "tuple[int, bool] | None":
    """(bytes of an item, whether items hold Python objects) of the numpy
    dtype d, or None when it is in a form numpy does not write or a state
    that disagrees with its own constructor, which another version of numpy
    may read otherwise."""
    if not isinstance(d, _Obj) or d.cls != "numpy.dtype" or d.bad or depth > MAX_DTYPE_DEPTH:
        return None
    if d.info is _UNSET:
        d.info = _read_dtype(d, depth)
    return d.info


def _whole_numbers(shape) -> bool:
    return type(shape) is tuple and all(type(n) is int and n >= 0 for n in shape)


def _read_dtype(d: _Obj, depth: int) -> "tuple[int, bool] | None":
    args, state = d.args, d.state
    if type(args) is not tuple or not 1 <= len(args) <= 3 or type(args[0]) is not str:
        return None
    spec = _DTYPE_SPEC.match(args[0])
    if not spec:
        return None
    kind, n = spec.group(1), int(spec.group(2))
    if kind in _ITEM_SIZES:
        if n not in _ITEM_SIZES[kind]:
            return None
        size = n
    else:
        size = 4 * n if kind == "U" else n
        if size > MAX_ITEM_SIZE:
            return None
    objects = kind == "O"
    if state is None:
        return size, objects
    if type(state) is not tuple or len(state) not in (8, 9):
        return None
    version, order, sub, names, fields, elsize, _align, flags = state[:8]
    if (type(version) is not int or version not in (3, 4) or order not in _BYTE_ORDERS
            or type(elsize) is not int or type(flags) is not int):
        return None
    if sub is not None:  # an array of items: V<bytes>, the item and its shape
        base = _dtype_extent(sub[0], depth + 1) if type(sub) is tuple and len(sub) == 2 else None
        if base is None or kind != "V" or names is not None or fields is not None or not _whole_numbers(sub[1]):
            return None
        if size != base[0] * math.prod(sub[1]) or elsize != size:
            return None
        objects = base[1]
    elif names is not None or fields is not None:  # a structure
        if kind != "V" or type(names) is not tuple or type(fields) is not _Dict or fields.big or elsize != size:
            return None
        for field in fields.values():
            if type(field) is not tuple or len(field) not in (2, 3):
                return None
            item = _dtype_extent(field[0], depth + 1)
            if item is None or type(field[1]) is not int or not 0 <= field[1] <= size - item[0]:
                return None
            objects = objects or item[1]
        if any(type(name) is not str or name not in fields for name in names):
            return None
    elif elsize != size and (kind in "SUV" or elsize != -1):
        return None
    return (size, objects) if (flags & 1 == 1) == objects else None


def _joblib_array(wrapper: _Obj, stream, start: int, size: int) -> "tuple[int, bool]":
    """Where joblib's unpickler goes on after it has read the array that
    follows the BUILD of wrapper, which ends at start: (that position, False),
    or (start, True) when the array holds objects and a pickle that
    pickle.load reads begins there. _Unread when it cannot be told."""
    attrs = wrapper.attrs
    if wrapper.bad:
        raise _Unread("its attributes are not set in a form the scanner reads")
    shape, dtype = attrs.get("shape"), _dtype_extent(attrs.get("dtype"))
    if not _whole_numbers(shape):
        raise _Unread("its shape is not a tuple of whole numbers")
    if dtype is None:
        raise _Unread("its dtype is not one the scanner can size")
    itemsize, objects = dtype
    if objects:
        return start, True
    aligned = attrs.get(JOBLIB_ALIGNMENT)
    if aligned is not None and type(aligned) not in (int, bool, str, tuple):  # the result of a call may be None
        raise _Unread("its alignment is not a value the scanner reads")
    at = start
    if aligned is not None:  # one byte of padding length, and the padding
        if at >= size:
            raise _Unread("the array lies beyond the end of the file")
        stream.seek(at)
        at += 1 + stream.read(1)[0]
    at += math.prod(shape) * itemsize
    if at > size:
        raise _Unread("the array lies beyond the end of the file")
    return at, False


def pickle_globals(data) -> tuple[list[str], str | None]:
    """Return (imports, error) for bytes or an mmap (walked in place, any
    size). Handles concatenated pickles (multiple STOPs)."""
    w = walk(data)
    return w.imports, w.error


def walk(data, count: int | None = None, arrays: bool = True, torchscript: bool = False) -> Walk:
    """Walk every concatenated pickle in data, or exactly the first count
    (fewer is an error; what follows them is not read).

    The unpickler's stack and memo are modelled, so STACK_GLOBAL names the two
    values really on the stack. An operand that is not a known str (computed at
    load time, say) is recorded as <unknown>, which is never on the safe list.

    With arrays, the bytes that joblib reads between the opcodes are skipped as
    its unpickler skips them. A plain pickle.load takes those bytes for
    opcodes, so a file with such an array is walked once more that way, and a
    dangerous import in it is reported too."""
    w = Walk(torchscript)
    size = len(data)
    stream = data if isinstance(data, mmap.mmap) else io.BytesIO(data)
    stream.seek(0)
    done, whole = 0, True
    while stream.tell() < size and done != count:
        if not _one_pickle(w, stream, size, arrays):
            whole = False
            break
        done += 1
        # Skip padding between concatenated pickles.
        rest = stream.read(1)
        if not rest:
            break
        stream.seek(-1, io.SEEK_CUR)
    if whole and count is not None and done < count:
        w.error = f"{done} of {count} pickles"
    if w.arrays:
        plain = walk(data, count, arrays=False, torchscript=torchscript)
        seen = set(w.imports)
        for full in dict.fromkeys(plain.imports):
            if full not in seen and is_dangerous(*plain.split(full)):
                w.imports.append(full)
                if full in plain.paths:
                    w.paths[full] = plain.paths[full]
    return w


def _one_pickle(w: Walk, stream, size: int, arrays: bool, inner: bool = False) -> bool:
    """Walks the pickle at the position of stream up to its STOP; False when
    it could not be read to the end, and w.error or w.unread says why. inner
    says that pickle.load reads it, from where a wrapper of joblib has its
    array: it takes the whole of a frame that goes on after its STOP."""
    found = w.imports
    stack: list = []
    memo: dict[int, object] = {}
    vals = _Values() if arrays else None
    frame_end = 0  # where the frame of the last FRAME opcode ends

    def push(value):  # a value from the memo or under DUP: the loader may come back this way
        w.seen += value is _LOADER_REF
        if isinstance(value, _Ref):
            w.shown[value.name] = w.shown.get(value.name, 0) + 1
        stack.append(value)

    try:
        for op, arg, pos in genops(stream):
            name = op.name
            if vals is not None:
                try:
                    vals.step(op, arg)
                except Exception:  # the exact model of values must not end the walk
                    vals = None
            if op.proto > MODELLED_PROTOCOL:
                found.append(f"{UNKNOWN}.{UNKNOWN}")
                _stack_effect(stack, op)
            elif name in STRING_OPS and isinstance(arg, (str, bytes)):
                text = arg.decode("latin-1") if isinstance(arg, bytes) else arg
                stack.append(text if len(text) <= MAX_NAME else _Text(_text_of(text), coded=_latin1(text)))
            elif name in BYTES_OPS:
                # Kept only once the loader is on the stack and up to a
                # limit, so the memo does not hold a pickle of large byte
                # strings in memory. A literal not kept is a call not followed.
                keep = bool(w.seen) and w.kept + len(arg) <= MAX_DECOMPRESSED
                w.kept += len(arg) if keep else 0
                text = _text_in(arg)
                stack.append(_Text(text, bytes(arg) if keep else None) if keep or text else _RAW)
            elif name == "MEMOIZE":  # the index always advances, whatever is on top
                memo[len(memo)] = _top(stack)
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = _top(stack)
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                push(memo.get(int(arg)))
            elif name == "DUP":
                push(_top(stack))
            elif name == "POP":  # pops a MARK too, as both unpicklers do
                if stack:
                    stack.pop()
            elif name in ("GLOBAL", "INST"):
                mod, _, attr = str(arg).partition(" ")
                value = _Ref(w.found(mod, attr))
                if found[-1] == LOADER:
                    w.seen += 1  # INST calls it at once, on arguments the walk does not follow
                    value = _LOADER_REF if name == "GLOBAL" else None
                if name == "INST":
                    value = w.call(value, w.arguments(_above_mark(stack)))
                stack.append(value)
            elif name == "STACK_GLOBAL":
                attr, mod = _pop(stack), _pop(stack)
                stack.append(_Ref(w.found(mod if isinstance(mod, str) else UNKNOWN, attr if isinstance(attr, str) else UNKNOWN)))
                if found[-1] == LOADER:
                    w.seen += 1
                    stack[-1] = _LOADER_REF
            elif name in ("EXT1", "EXT2", "EXT4"):  # a global from the copyreg extension registry
                found.append(f"<extension>.{arg}")
                stack.append(None)
            elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
                items = [_pop(stack) for _ in range(int(name[-1]))][::-1]
                args = w.arguments(items)
                if name == "TUPLE1" and isinstance(items[0], _Text) and items[0].data is not None:
                    args.payload = items[0].data
                if name == "TUPLE1" and isinstance(args, _Box) and isinstance(items[0], _Ref):
                    args.lone = items[0].name
                if name == "TUPLE2" and isinstance(args, _Box) and isinstance(items[0], _Ref) and type(items[1]) is str:
                    args.pair = (items[0].name, items[1])
                if name == "TUPLE2" and isinstance(args, _Box) and type(items[1]) is str:
                    args.tag = (items[0], items[1])
                stack.append(args)
            elif name == "TUPLE":
                stack.append(w.arguments(_above_mark(stack)))
            elif name == "EMPTY_TUPLE":
                stack.append(None)
            elif name in ("EMPTY_LIST", "EMPTY_DICT", "EMPTY_SET"):
                stack.append(_EMPTY)
            elif name in ("LIST", "DICT", "FROZENSET"):
                box = _Box()
                stack.append(box if w.hold(box, _above_mark(stack)) or box.member else _EMPTY)
            elif name in ("APPENDS", "SETITEMS", "ADDITEMS", "APPEND", "SETITEM"):
                items = (_above_mark(stack) if name.endswith("S") else
                         [_pop(stack) for _ in range(1 if name == "APPEND" else 2)])
                stack.append(w.add(_pop(stack), items))
            elif name in ("REDUCE", "NEWOBJ"):
                args, func = _pop(stack), _pop(stack)
                payload = getattr(args, "payload", None)
                if name == "REDUCE" and func is _LOADER_REF and payload is not None:
                    w.called += 1
                    w.payloads.append(payload)
                if name == "NEWOBJ" and isinstance(func, _Ref):
                    w.built[func.name] = w.built.get(func.name, 0) + 1
                    w.function_made(func)
                if name == "REDUCE" and w.type_tag(func, args):
                    stack.append(args.tag[0])  # restore_type_tag returns its first argument
                elif name == "REDUCE" and (made := w.dill_type(func, args)):
                    stack.append(made)
                else:
                    stack.append(_MEMBER if name == "REDUCE" and w.enum_member(func, args) else w.call(func, args))
            elif name == "NEWOBJ_EX":
                kwargs, args, func = _pop(stack), _pop(stack), _pop(stack)
                if isinstance(func, _Ref):
                    w.built[func.name] = w.built.get(func.name, 0) + 1
                    w.function_made(func)
                stack.append(w.call(func, args, kwargs))
            elif name == "OBJ":
                args = _above_mark(stack)
                stack.append(w.call(args[0] if args else None, w.arguments(args[1:])))
            elif name == "FRAME":
                frame_end = pos + 9 + arg
            elif name == "BUILD":
                state, obj = _pop(stack), _pop(stack)
                wrapped = isinstance(obj, _Box) and JOBLIB_WRAPPER in obj.made
                w.member_misused = w.member_misused or obj is _MEMBER
                if isinstance(obj, _Box):
                    if isinstance(state, (str, _Text)):  # __setstate__ gets the text itself
                        for made in obj.made:
                            w.pass_to(made, w.arguments([state]))
                    w.hold(obj, (state,))
                elif isinstance(obj, _Ref):
                    w.misused[obj.name] = "sets attributes of {} itself"
                # A class stays known when its attributes are set; the
                # loader does not, as a call of it would do something else.
                stack.append(obj if isinstance(obj, (_Box, _Ref)) else None)
                if wrapped or vals is not None and vals.wrapper is not None:
                    if arrays and not _skip_array(w, stream, size, vals, pos, frame_end):
                        return False
            else:
                _stack_effect(stack, op)
            if name == "STOP":
                if inner and frame_end > stream.tell():
                    raise _Unread("a frame of the pickle of an object array goes on after its STOP")
                break
    except _Unread as exc:
        w.unread = str(exc)
        return False
    except Exception as exc:  # malformed or truncated: suspicious by itself
        w.error = f"{type(exc).__name__}: {exc}"
        return False
    return True


def _skip_array(w: Walk, stream, size: int, vals: "_Values | None", pos: int, frame_end: int) -> bool:
    """After the BUILD of a joblib array wrapper (the opcode at pos, ended at
    the position of stream): moves stream to where joblib's unpickler goes on.
    An array of objects is a pickle, walked here with its own stack and memo;
    False when that pickle could not be read to its end (the loader stops
    there too). _Unread when it cannot be told where the opcodes go on."""
    wrapper = vals.wrapper if vals is not None else None
    if vals is not None:
        vals.wrapper = None
    if wrapper is None:
        raise _Unread("the scanner did not follow the object that joblib reads the array into")
    end = stream.tell()
    # A frame that goes on after the BUILD is read whole before the array is:
    # the array then begins after the frame, and the rest of the frame comes
    # first. joblib closes the frame at the BUILD.
    if pos < frame_end != end:
        raise _Unread("the frame of the array's wrapper goes on after it")
    start, objects = _joblib_array(wrapper, stream, end, size)
    w.arrays += 1
    stream.seek(start)
    return not objects or _one_pickle(w, stream, size, False, inner=True)


def opens_as_tar(data: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:"):
            return True
    except tarfile.TarError:
        return False
    except Exception:
        return True


def loaded_by_torch(location: str, payload: bytes, depth: int, member: str) -> "list[dict] | None":
    """Findings for bytes a pickle passes to the loader, or None when they are
    not read here as torch.load reads them, and the import stays critical.

    pickle.dumps of a tensor saves each storage in torch's legacy format:
    five pickles, the first of them the magic number, and raw storage after
    them that torch.load copies and does not unpickle. Only that form is
    read. Bytes that do not start with that exact first pickle are refused,
    because torch.load would unpickle whatever is there before it rejects
    the file; so is a zip archive, which torch reads with its own reader.
    Bytes that also open as a tar archive are refused: older torch.load
    reads those as its tar format, and five small pickles fit in the name
    field of a tar header.

    No import is rated below high in these bytes: a saved storage holds
    torch's own names only, so a class of a package the scanner does not
    know has no business there."""
    if depth >= MAX_DEPTH or not payload.startswith(TORCH_MAGIC) or opens_as_tar(payload):
        return None
    w = walk(payload, TORCH_LEGACY_PICKLES)
    if w.error:
        return None
    inner = f"{member}/{LOADED}" if member else LOADED
    return walk_findings(location, w, True, inner, False, depth + 1, lower=False)


def shown(text: str) -> str:
    """text as a message shows it: quoted, on one line, control characters
    escaped."""
    return ascii(text) if text else ""


def one_line(name: str) -> str:
    """A name a file chose, as a message shows it: as it is when every
    character prints, quoted and escaped when one does not."""
    return name if name.isprintable() else ascii(name)


def listed(name: str) -> str:
    """name as one item of a comma-separated list: no identifier holds a
    comma or a backslash, so only a made-up one is changed."""
    return name.replace("\\", r"\x5c").replace(",", r"\x2c")


def unlisted(globals_: str) -> list[str]:
    """The names listed wrote."""
    return [g.replace(r"\x2c", ",").replace(r"\x5c", "\\") for g in globals_.split(",")]


def split(full: str) -> tuple[str, str]:
    mod, _, name = full.rpartition(".")
    return mod, name


def findings_for(location: str, data, strict: bool = True, member: str = "", named_only: bool = False,
                 depth: int = 0, torchscript: bool = False) -> list[dict]:
    """Findings for one pickle stream. With strict=False (a file selected by
    sniffing only) a stream that does not parse and imports nothing is ignored.
    With named_only (a model file whose first byte merely could start a
    pickle), only globals named by known strings count: an extension code or a
    computed operand fails at load time unless a named global ran first, and
    raw weights produce them by chance."""
    return walk_findings(location, walk(data, torchscript=torchscript), strict, member, named_only, depth)


def walk_findings(location: str, w: Walk, strict: bool, member: str, named_only: bool, depth: int,
                  lower: bool = True) -> list[dict]:
    imports, err = w.imports, w.error
    if named_only:
        imports = [i for i in imports if "<" not in i]
        if not imports:
            return []
    if not strict and err and not imports:
        return []
    where = f" (in {member})" if member else ""
    out = []

    def add(sev: str, msg: str, **kw):
        f = {"detection_id": "CG-SC-001", "severity": sev, "location": location, "message": msg + where, **kw}
        if member:
            f["attributes"] = {"member": member}
        out.append(f)

    loaded: "list[dict] | None" = None
    payloads = list(dict.fromkeys(w.payloads))
    if w.followed and not err and len(payloads) <= MAX_MEMBERS:
        loaded = []
        for payload in payloads:
            inner = loaded_by_torch(location, payload, depth, member)  # not lowered, at any depth
            if inner is None:
                loaded = None
                break
            loaded += inner

    for full in sorted(set(imports)):
        mod, name = w.split(full)
        if full == LOADER and loaded is not None:
            continue  # every call was followed: what the bytes hold is reported below
        imp = one_line(full)
        text = shown(w.given.get(full, ""))
        unknown = "high" if not lower else unknown_severity(mod, name, w.only_built(full))
        if is_dangerous(mod, name):
            if w.only_members(full) or w.only_types(full):
                continue  # enum members of classes on the safe list, never called; built-in types that dill looks up
            add("critical", f"pickle imports {imp}: arbitrary code execution when loaded", evidence=imp)
        elif text and is_safe(mod, name):
            add("high", f"pickle calls {imp} with text ({text}), which no genuine pickle does: "
                        "it runs the text if that name is replaced on the machine that loads it", evidence=imp)
        elif text and unknown == "medium":
            add("high", f"pickle calls {imp}, a class the scanner does not know, with text that could be a "
                        f"command ({text})", evidence=imp)
        elif full in w.misused:
            add("high", f"pickle {w.misused[full].format(imp)}, which no genuine pickle does", evidence=imp)
        elif is_safe(mod, name):
            continue
        elif unknown == "high":
            add("high", f"pickle imports {imp}, which is not on the known-safe list", evidence=imp)
        else:
            add("medium", f"pickle imports {imp}, a class of a package the scanner does not know: "
                          "loading the file imports that package", evidence=imp)
    if w.unread:
        add("high", f"bytes after a joblib array were not read ({w.unread}), and joblib.load unpickles them")
    if err:
        add("medium", f"pickle could not be fully parsed ({err}); possibly obfuscated")
    if imports:
        attrs = {"globals": ",".join(listed(i) for i in sorted(set(imports)))}
        if member:
            attrs["member"] = member
        out.append({"detection_id": "CG-SC-009", "severity": "info", "location": location,
                    "message": f"{len(set(imports))} import(s) in pickle" + where, "attributes": attrs})
    return out + (loaded or [])


_UNREAD_ARCHIVES = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"),
                    (b"\x04\x22\x4d\x18", "LZ4"))  # joblib reads an lz4 frame; the standard library cannot
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def unread_archive(head: bytes) -> str:
    """The name of an archive format the standard library cannot open, or ""."""
    for magic, kind in _UNREAD_ARCHIVES:
        if head.startswith(magic):
            return kind
    return ""


# What the zstd and compress tools write, which pandas.read_pickle and others
# open by the file's extension (.zst). The scanner cannot, and a zstd frame
# starts with "(", a pickle opcode: walked as a pickle it would be skipped as
# garbage and read as clean. Told apart only under the names that are walked
# as pickles, since a .tar.zst of anything else is not a model.
_ZSTD = b"\x28\xb5\x2f\xfd"


def unread_stream(head: bytes) -> str:
    """The name of a compressed stream that is named as a model and that the
    scanner cannot open (zstd, compress), or ""."""
    if head.startswith(_ZSTD):
        return "zstd"
    # compress(1): the magic, then flags with the reserved bits clear and 9 to 16 code bits.
    if head[:2] == b"\x1f\x9d" and len(head) > 2 and head[2] & 0x60 == 0 and 9 <= head[2] & 0x1f <= 16:
        return "compress (.Z)"
    return ""


def leaves_directory(name: str) -> bool:
    """Whether unpacking a member under this name writes outside the target
    directory: an absolute path, a drive, or a ".." component."""
    n = name.replace("\\", "/")
    return n.startswith("/") or bool(_DRIVE.match(name)) or ".." in n.split("/")


def traversal(location: str, name: str, member: str) -> dict:
    attrs = {"member": member} if member else {}
    return {"detection_id": "CG-SC-001", "severity": "high", "location": location, "attributes": attrs,
            "message": f"archive member path leaves the directory it is unpacked into: {name[:120]!r} (path traversal)"
                       + (f" (in {member})" if member else "")}


def two_names(location: str, raw: str, seen: str, member: str) -> dict:
    """A zip member that has two names: the one in the central directory, which PyTorch's reader and most others
    use, and the one a 0x7075 "Unicode Path" extra field gives Python's zipfile instead. The archive is read by
    one reader as one set of files and by the other as another, so what a name says of a member is not trusted."""
    attrs = {"member": member} if member else {}
    return {"detection_id": "CG-SC-001", "severity": "high", "location": location, "attributes": attrs,
            "message": f"archive member has two names, {raw[:120]!r} in the central directory and {seen[:120]!r} in a "
                       "Unicode Path field: readers disagree on what the file is, so it is walked as a pickle under "
                       "the first" + (f" (in {member})" if member else "")}


def not_scanned(location: str, reason: str, member: str = "") -> dict:
    """Content the scanner could not read in full. An unscanned file is not a
    clean one: high severity fails the default gate (fail closed)."""
    attrs = {"not_scanned": reason}
    if member:
        attrs["member"] = member
    return {"detection_id": "CG-SC-001", "severity": "high", "location": location,
            "message": f"not scanned: {reason}" + (f" (in {member})" if member else ""), "attributes": attrs}


def each_check(location: str, checks, member: str = "") -> list[dict]:
    """The findings of checks, each run on its own. An error in one, also one
    in the scanner itself, is a finding on this file or member: a file made to
    raise one hides neither what the other checks find nor what is in the
    other files."""
    out = []
    for check in checks:
        try:
            out += check()
        except OSError as err:
            out.append(not_scanned(location, f"could not be read ({err.strerror or type(err).__name__})", member))
        except Exception as err:
            out.append(not_scanned(location, f"the scanner failed on it ({type(err).__name__})", member))
    return out


# --- content sniffing -------------------------------------------------------

LEGACY_FIRST = (b"(", b"c", b"]", b"}", b"I", b"S", b"V", b"N")
# Every opcode the unpickler accepts first (it takes nothing from the stack),
# protocol 2+ opcodes without a PROTO header included.
START_OPS = frozenset(op.code.encode("latin-1") for op in pickletools.opcodes if not op.stack_before and op.code != ".")


def _json_text(word: str) -> bytes:
    """A pattern for word inside a JSON string, where each character may be
    written as its \\uXXXX escape. Two backslashes, and one before a quote,
    are how JSON stands inside a string of a .pbtxt file."""
    return b"".join(b"(?:%s|\\\\{1,2}u(?i:%04x))" % (re.escape(c).encode(), ord(c)) for c in word)


def _json_search(plain: bytes, escaped: bytes):
    """A search for plain, and for escaped only in data with an escape, as the
    files searched can be gigabytes and the first is the fast one."""
    find, find_escape, find_escaped = re.compile(plain).search, re.compile(rb"\\u00").search, re.compile(escaped).search
    return lambda data: find(data) or find_escape(data) and find_escaped(data)


_CLASS_NAME = _json_text("class_name")
names_class = _json_search(rb'"class_name"', rb'"%s"' % _CLASS_NAME)
lambda_layer = _json_search(
    rb'"class_name\\?"\s*:\s*\\?"Lambda\\?"|__lambda__',
    rb'"%s\\?"\s*:\s*\\?"(?:%s|%s)\\?"' % (_CLASS_NAME, _json_text("Lambda"), _json_text("__lambda__")))
CHAT_TEMPLATE = re.compile(rb"chat_template")
# The key in JSON text, each character as written or as a \u escape.
CHAT_TEMPLATE_JSON = re.compile(b"".join(rb"(?:%c|\\u(?i:%04x))" % (c, c) for c in b"chat_template"))
TEMPLATE_ESCAPE = re.compile(r"__class__|__globals__|__subclasses__|__builtins__|__import__|__mro__|"
                             r"__getattribute__|__getattr__|gi_frame|f_globals|f_builtins|"
                             r"os\.popen|cycler\.__init__|joiner\.__init__|namespace\.__init__|lipsum\.__globals__")
# The special tokens transformers passes to a chat template, and the GGUF
# id key of each but the list.
SPECIAL_TOKENS = ("bos_token", "eos_token", "unk_token", "sep_token", "pad_token", "cls_token", "mask_token",
                  "additional_special_tokens")
GGUF_TOKEN_IDS = {"bos_token": ("bos",), "eos_token": ("eos",), "unk_token": ("unknown",),
                  "sep_token": ("seperator", "separator"), "pad_token": ("padding",), "cls_token": ("cls",),
                  "mask_token": ("mask",)}
# transformers 5 also passes any other *_token key of the config: where the
# tokens are not known, every such name is unknown too.
ANY_TOKEN = "*_token"
_UNKNOWN_TOKENS = {name: [None] for name in SPECIAL_TOKENS + (ANY_TOKEN,)}
TEMPLATE_WINDOW = 65536             # bytes read after each "chat_template" in raw metadata
MAX_TEMPLATE = 16 * 1024**2         # template text read whole: tokenizer JSON, or a .jinja file
TEMPLATE_ESCAPED = "contains a Jinja sandbox escape: code execution when rendered"
# The template reader (_Reader) takes at most this many tokens of template
# code per file, over all its readings, with one more for each string it
# computes: a few seconds at worst, some fifty times a large real template.
# Past it the file fails closed (high), as past MAX_TEMPLATE.
MAX_TEMPLATE_TOKENS = 1_000_000
# The reader keeps at most MAX_TEXTS strings a value may be, each computed one
# of at most MAX_LITERAL characters, puts at most MAX_TEMPLATE_VALUES pairs of
# them together, and follows lists in lists this deep. Past these a value is
# one it does not know, or, for the depth, all its levels as one (_flat).
MAX_TEMPLATE_VALUES = 32
MAX_TEXTS = 256
MAX_LITERAL = 256
MAX_TEMPLATE_NESTING = 6
TEMPLATE_UNREAD = (f"has more than {MAX_TEMPLATE_TOKENS} tokens of code, or brackets nested too deep: "
                   "names built from parts were not read to the end")
# Text of the template reaches an attribute name in a way the reader does not
# compute (a macro's output, a filter it does not know, a block it cannot
# parse): it fails closed (high), as past the budget.
TEMPLATE_UNSURE = ("builds an attribute name from its own text in a way the reader does not compute, or holds a block "
                   "that is not valid Jinja: it may be a sandbox escape")
TEMPLATE_TOO_LONG = f"is longer than the {MAX_TEMPLATE}-byte limit: it was read only to the limit"
GGUF_MAX_STRINGS = 1 << 24  # GGUF keys and strings walked per file: about 3 s
TEMPLATE_AFTER_STRINGS = (f"follows GGUF metadata that was not read (more than {GGUF_MAX_STRINGS} keys and strings, "
                          "or an entry that does not parse): it was not read whole")
# A template that Jinja itself refuses, by one of the exact forms of
# _Reader.refused, renders nothing: a warning (medium). A block the reader
# alone cannot parse stays TEMPLATE_UNSURE.
TEMPLATE_REFUSED = ("is not valid Jinja, so Jinja refuses to render it (a Go template of Ollama, or a quote that ends a "
                    "string early): a program that reads another template language may still render it")
TEMPLATE_NOT_READ = (TEMPLATE_UNREAD, TEMPLATE_UNSURE, TEMPLATE_TOO_LONG, TEMPLATE_AFTER_STRINGS, TEMPLATE_REFUSED)
_JSON_KEY = re.compile(rb'"\s*:\s*')
_JSON_STRING = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"', re.S)
_JSON_MARK = re.compile(rb'["\[\]{}]')
# The size of each GGUF scalar type and whether it is a signed integer;
# None is a float, which no check reads.
GGUF_SCALARS = {0: (1, False), 1: (1, True), 2: (2, False), 3: (2, True), 4: (4, False), 5: (4, True), 6: (4, None),
                7: (1, False), 10: (8, False), 11: (8, True), 12: (8, None)}
GGUF_STRING, GGUF_ARRAY = 8, 9
ONNX_LOCATION = re.compile(rb"location\x12([\x01-\x7f])")
TF_GRAPH_EXTENSIONS = (".pb", ".pbtxt")  # SavedModel (saved_model.pb) and frozen graphs
# Files that make a directory a model directory, where a .jinja file is a
# chat template; elsewhere .jinja is a web or config template.
MODEL_DIR_FILES = {"tokenizer_config.json", "tokenizer.json", "generation_config.json", "special_tokens_map.json",
                   "chat_template.json"}
MODEL_DIR_EXTENSIONS = (".safetensors", ".gguf")
# safetensors: the reference loader's header bound, and each dtype's
# size in bits.
SAFETENSORS_MAX_HEADER = 100_000_000
SAFETENSORS_DTYPES = {"BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "F8_E8M0": 8, "F4": 4, "F6_E2M3": 6,
                      "F6_E3M2": 6, "I16": 16, "U16": 16, "F16": 16, "BF16": 16, "I32": 32, "U32": 32, "F32": 32,
                      "I64": 64, "U64": 64, "F64": 64, "C64": 64}
SAFETENSORS_KEYS = re.compile(rb'"(?:dtype|data_offsets|__metadata__)"')
SAFETENSORS_CUT = "the file ends with its header"
SAFETENSORS_MESSAGES = {
    "high": "safetensors header is invalid: the loader refuses the file, "
            "and bytes outside its tensors can carry another format",
    "medium": "safetensors metadata is unusual for weights: a tool that reads the metadata may run what it holds",
}
B64_URLSAFE = str.maketrans("-_", "+/")


def uncompressed_name(name: str) -> str:
    """name in lower case without a compression suffix (model.pkl.gz is model.pkl)."""
    low = name.lower()
    for comp in (".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"):
        if low.endswith(comp):
            low = low[: -len(comp)]
    return low


def model_ext(name: str) -> bool:
    base = os.path.basename(uncompressed_name(name))
    return os.path.splitext(base)[1] in EXTENSIONS or base in ("pickle", "data.pkl", "storages", "tensors")


def core_ext(name: str) -> bool:
    """Extensions that are always pickles: an unparseable one is reported."""
    low = name.lower()
    return low.endswith((".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill")) or os.path.basename(low) == "data.pkl"


def looks_like_pickle(head: bytes, legacy_ok: bool) -> bool:
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return True
    return legacy_ok and head[:1] in LEGACY_FIRST


def bounded(make, data: bytes, pad: bytes = b"") -> tuple[bytes | None, bool]:
    """Decompress every concatenated stream, as gzip.open, bz2.open,
    lzma.open and joblib do, up to MAX_DECOMPRESSED bytes in all. make
    returns a fresh decompressor; pad is skipped between streams (gzip's zero
    padding). Returns (output, cut): output is None when data does not start
    with a valid stream; cut is True when there is more than MAX_DECOMPRESSED
    bytes, so only the start is scanned. Leftover bytes that are not another
    stream are ignored, as those loaders ignore or refuse them."""
    out, rest, first = bytearray(), data, True
    while rest:
        room = MAX_DECOMPRESSED - len(out)
        if room <= 0:
            return bytes(out), True
        decomp = make()
        try:
            out += decomp.decompress(rest, room)
        except Exception:
            if first:
                return None, False
            break
        if not decomp.eof:  # cut at the bound, or a truncated stream
            return bytes(out) or None, len(out) >= MAX_DECOMPRESSED
        first = False
        rest = decomp.unused_data.lstrip(pad) if pad else decomp.unused_data
    return bytes(out) or None, False


def compressed_magic(head: bytes) -> bool:
    """Whether head starts like one of the streams unwrap reads. A zlib header
    is two bytes that raw numbers often hold, so it must also decompress."""
    if head[:2] == b"\x1f\x8b" or head[:3] in (b"BZh", b"\x5d\x00\x00") or head[:6] == b"\xfd7zXZ\x00":
        return True
    return head[:1] == b"\x78" and unwrap(head)[0] is not None


def unwrap(data) -> tuple[bytes | None, bool]:
    """One layer of gzip/zlib/bz2/xz/lzma as (output, cut) (see bounded), or (None, False)."""
    head = bytes(data[:6])
    if head[:2] == b"\x1f\x8b":
        return bounded(lambda: zlib.decompressobj(wbits=31), data, b"\x00")
    if head[:1] == b"\x78" and len(head) > 1 and (head[0] * 256 + head[1]) % 31 == 0:
        return bounded(zlib.decompressobj, data)
    if head[:3] == b"BZh":
        return bounded(bz2.BZ2Decompressor, data)
    if head == b"\xfd7zXZ\x00":
        return bounded(lzma.LZMADecompressor, data)
    if head[:3] == b"\x5d\x00\x00":
        return bounded(lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE), data)
    return None, False


# --- names a chat template builds -------------------------------------------
#
# A template can also build a listed name from parts ('__glo' ~ 'bals__') and
# hand it to a place where Jinja reads an attribute by a computed name: x[...],
# x|attr(...), attribute=..., str.format. The reader works out what text
# written in the template can arrive there. It takes no account of order,
# branches, loops or scopes: a name holds every value any statement gives it,
# a key every value any dict or namespace holds under it, and a macro's
# parameter every argument of any call; the template is read again until none
# of them grows. So recursion, aliases, a value carried from one pass of a
# loop to the next and calls before or after a change need no rules of their
# own, and what the reader does not follow is _ANY, which fails closed.
_JINJA_OPEN = re.compile(r"\{[{%#]")
# As Jinja's lexer reads them: strings, Unicode names, floats, ints in any
# base, and operators. An unclosed string runs to its next quote or none.
_JINJA_TOKEN = re.compile(
    r"""\s*(?:(?P<s>'(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)|(?P<n>[^\W\d]\w*)|"""
    r"""(?P<f>(?<!\.)\d[\d_]*(?:\.\d[\d_]*(?:[eE][-+]?\d[\d_]*)?|[eE][-+]?\d[\d_]*))|"""
    r"""(?P<d>0[bB][01_]+|0[oO][0-7_]+|0[xX][\da-fA-F_]+|\d[\d_]*)|(?P<o>\}\}|%\}|//|\*\*|[=!<>]=|\S))""", re.S)
# {% raw %} text runs to the first {% endraw %}, quotes and all.
_JINJA_RAW = re.compile(r"[-+]?\s*raw\s*[-+]?%\}")
_JINJA_ENDRAW = re.compile(r"\{%[-+]?\s*endraw\s*[-+]?%\}")
# The format strings the reader computes. After "%" comes a letter alone, as
# '%999999999s' would build a huge string. A str.format field is an index or a
# name, and a spec of at most three-digit widths ("{:_^11}"): "{0.__class__}"
# reads an attribute, and "{:{}}" takes its width from an argument.
_JINJA_PERCENT = re.compile(r"(?:[^%]|%[-+ #]*[a-zA-Z%])*")
_JINJA_FIELDS = re.compile(
    r"(?:[^{}]|\{\{|\}\}|\{(?:\d*|[A-Za-z_]\w*)(?:![rsa])?(?::(?:[^{}\d]|\d{1,3}(?!\d))*)?\})*")
_JINJA_WIDE = ("center", "ljust", "rjust", "zfill", "expandtabs")  # their int argument is a width
_JINJA_WORD = re.compile(r"([-\s({\[<]+)")
_NAME_CHAR = re.compile(r"[^\W\d]")
_JINJA_MARKS = re.compile(r"[^\w\x80-\U0010ffff]+")  # ASCII characters that no name holds, one at least


def _str_format(v: str, args: tuple) -> str:
    """v.format(*args), for the fields _JINJA_FIELDS allows."""
    if not _JINJA_FIELDS.fullmatch(v):
        raise ValueError("field")
    return v.format(*args)


def _format(v: str, args: tuple) -> str:
    """v % args, for the conversions _JINJA_PERCENT allows."""
    if not _JINJA_PERCENT.fullmatch(v):
        raise ValueError("conversion")
    return v % args


def _title(v: str) -> str:
    """v|title: the first character of each word as a capital, a word being
    what spaces, hyphens and opening brackets part."""
    return "".join(w[0].upper() + w[1:].lower() for w in _JINJA_WORD.split(v) if w)


# Filters and str methods the reader computes on literals: the name and its
# function (a method's, where it differs from the filter's, under "." and its
# name).
_JINJA_FOLDS = {
    ".format": lambda v, *a: _str_format(v, a), "list": tuple, "safe": str, "e": str, "escape": str,
    "forceescape": str, "casefold": str.casefold, "removeprefix": str.removeprefix,
    "removesuffix": str.removesuffix, "center": str.center, "ljust": str.ljust, "rjust": str.rjust,
    "zfill": str.zfill, "expandtabs": str.expandtabs, "split": lambda v, *a: tuple(v.split(*a)),
    "rsplit": lambda v, *a: tuple(v.rsplit(*a)), "partition": str.partition, "rpartition": str.rpartition,
    "lower": str.lower, "upper": str.upper, "capitalize": str.capitalize, "title": _title, ".title": str.title,
    "swapcase": str.swapcase, "strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip, "trim": str.strip,
    "replace": str.replace, "string": str, "reverse": lambda v: v[::-1],
    "first": lambda v: v[0], "last": lambda v: v[-1],
    "join": lambda v, sep="": sep.join(v), ".join": lambda v, items: v.join(items),
    "format": lambda v, *a: _format(v, a),
}
_TUPLE_FOLDS = frozenset(("join", "reverse", "first", "last", "list"))
# Strings that escape "<" and quotes in what is joined to them later: what is
# computed on them is one of the strings they may be, never the only one.
_JINJA_MARKUP = frozenset(("safe", "e", "escape", "forceescape"))
# Filters, and methods of a string or list, whose result is a number or a bool.
_JINJA_NUMERIC = frozenset(("length", "count", "int", "float", "abs", "round", "wordcount", "startswith", "endswith",
                            "isdigit", "isalpha", "isalnum", "isspace", "islower", "isupper", "isnumeric", "find",
                            "rfind", "index", "rindex"))
# Those that build a string, or a list of strings, from the value they are
# applied to, and those that also put a separator or text of their own in it.
# Of the first, _JINJA_CUTS never put an argument in the result.
_JINJA_SPLITS = frozenset(("split", "rsplit", "splitlines", "partition", "rpartition"))
_JINJA_CUTS = frozenset(("split", "rsplit", "splitlines", "trim", "strip", "lstrip", "rstrip", "removeprefix",
                         "removesuffix"))
_JINJA_TRIMS = _JINJA_SPLITS | frozenset(("tojson", "trim", "strip", "lstrip", "rstrip", "lower", "upper", "title",
                                          "capitalize", "casefold", "swapcase", "string", "safe", "e", "escape",
                                          "removeprefix", "removesuffix"))
_JINJA_TEXTS = frozenset(("join", "format", "replace", "center", "ljust", "rjust", "zfill", "expandtabs", "translate",
                          "truncate", "indent", "wordwrap", "urlize", "pprint", "xmlattr", "striptags", "forceescape",
                          "urlencode", "filesizeformat"))
_JINJA_KEEPS = frozenset(("list", "sort", "reverse", "unique", "select", "reject", "selectattr", "rejectattr"))
_JINJA_PICKS = frozenset(("first", "last", "min", "max", "random"))  # one of the items
# Filters that read an attribute named by an argument: attribute= (name= for
# attr), and for these the positional argument at this index.
_JINJA_ATTR_FILTERS = {"attr": 0, "selectattr": 0, "rejectattr": 0, "groupby": 0, "sum": 0, "join": 1, "unique": 1,
                       "min": 1, "max": 1, "sort": 2}
# TEMPLATE_ESCAPE lists these after the object they belong to (os.popen); read
# by a computed name they are an escape whatever the object.
_JINJA_LISTED = re.compile(r"(?:popen|__init__)\Z")
# Methods that change a list or dict in place. The reader does not follow the
# change, so in a template that names one, what is read out of a list or dict
# is _ANY. A renderer with Jinja's immutable sandbox refuses these methods, so
# a template made for one has none.
_JINJA_MUTATORS = frozenset(("append", "extend", "insert", "remove", "pop", "clear", "sort", "reverse",
                             "add", "discard", "update", "setdefault", "popitem"))
_JINJA_METHODS = frozenset(n for t in (str, list, dict, tuple) for n in dir(t) if n[0] != "_")
_DICT_METHODS = frozenset(dir(dict))
_DICT_READS = frozenset(("get", "items", "keys", "values", "copy"))
# Every name with two underscores that a value of Python has. Another one ('__sentinel__') is a key and nothing else.
_DUNDERS = frozenset(n for t in (object, type, str, int, float, bool, type(None), list, dict, tuple, set, frozenset, range, slice, bytes,
                                 type(_title), type(len), type("".join), type(str.join), type(dict.items), type(map), type(re), type({}.keys()),
                                 type({}.items()), type({}.values()), type(iter(())), type(iter([])), type(iter({})), type(iter("")),
                                 type(_ for _ in ()), property, classmethod, staticmethod, Exception, types.CodeType, types.FrameType,
                                 types.TracebackType, types.MethodType, types.CoroutineType, types.AsyncGeneratorType, types.CellType)
                     for n in dir(t) if n.startswith("__")) | {"__html__", "__html_format__", "__slots__", "__file__", "__path__", "__spec__",
                                                               "__loader__", "__package__", "__wrapped__"}
_JINJA_GLOBALS = frozenset(("lipsum", "cycler", "joiner", "namespace", "dict", "range", "self", "caller", "loop",
                            "varargs", "kwargs", "super"))
_LOOP_NUMBERS = frozenset(("index", "index0", "revindex", "revindex0", "length", "depth", "depth0", "first", "last",
                           "changed"))
_JINJA_CONSTS = frozenset(("true", "false", "none", "True", "False", "None"))
# A name that may follow a string in an expression; any other is a syntax error.
_JINJA_AFTER_STRING = frozenset(("and", "or", "not", "in", "is", "if", "else"))
# The statements that an end tag closes ("generation" is of transformers).
_JINJA_PAIRED = frozenset(("if", "for", "set", "with", "macro", "call", "filter", "block", "autoescape", "generation"))
_JINJA_SINGLE = frozenset(("set", "else", "elif", "do", "include", "import", "from", "extends", "break", "continue"))
_JINJA_ANY_RAW = re.compile(r"\{%[-+]?\s*raw\b")
_JINJA_COMPARE = frozenset(("==", "!=", "<", ">", "<=", ">="))
_JINJA_INTS = {"+": int.__add__, "-": int.__sub__, "*": int.__mul__, "//": int.__floordiv__, "%": int.__mod__}
_JINJA_LEVEL = {"+": 1, "-": 1, "~": 2, "*": 3, "/": 3, "//": 3, "%": 3, "**": 4}


def template_severity(esc: str) -> str:
    """The severity of what template_escape or first_escape returned."""
    return "critical" if esc not in TEMPLATE_NOT_READ else "medium" if esc == TEMPLATE_REFUSED else "high"


def template_rank(esc: str) -> int:
    """The order in which the templates of one file are reported: an escape, a template not read, one Jinja refuses."""
    return ("critical", "high", "medium").index(template_severity(esc))


class TemplateTooLong(Exception):
    """Template code past the token budget of one file (MAX_TEMPLATE_TOKENS),
    or brackets nested deeper than the reader goes."""


class _NotJinja(Exception):
    """A block Jinja does not parse either, or that the reader cannot."""


class _Value:
    """What a value of the template may be, as far as the template's own text
    is in it. text: strings it may be; more: other strings with the
    template's text in them; open: also a value from outside (the
    conversation, the tools) or undefined, which is written as ''; item: what
    its items may be, as a list; keys: its keys, as a dict (None: any), and
    val what is under them; obj: a dict (1) or namespace (2) the template
    made, or either (3), whose attributes _Reader.cells holds. kind is a hint of its type, "n" a number,
    "s" a string, "l" a list; lit is the one literal it is, unless it is a value
    from outside. holds: it may be a list or dict with the template's text in
    it; own: it may have text of the template in it that can build a name, a
    letter or an underscore. table: a dict the template made of values that
    are plain (a literal string or a value of the conversation, none a list,
    a dict or text the reader does not compute), however many: val keeps
    MAX_TEXTS strings and then says "more". flat: all levels of a list or dict in one, itself being each of its items
    and values (_flat). via: it may be an attribute of a table, not one of its values (`t[key]` is
    `getattr(t, key)` where Jinja finds no such key: update, pop, __class__); it may be printed, joined and
    compared, and is nothing else until it is read as the callable it may be (_Reader.lookedup)."""
    __slots__ = ("text", "more", "open", "item", "keys", "val", "obj", "kind", "lit", "deep", "holds", "own", "table",
                 "via", "flat")

    def __init__(self, text=frozenset(), more=False, open=False, item=None, keys=frozenset(), val=None, obj=0,
                 kind="", lit=None, table=False, via=False):
        self.text, self.more, self.open, self.keys, self.obj, self.kind, self.table = text, more, open, keys, obj, kind, table
        self.via, self.flat = via, False
        self.lit = None if more else lit
        item = _flat(item) if item is not None and item.deep >= MAX_TEMPLATE_NESTING else item
        val = _flat(val) if val is not None and val.deep > 2 else val
        self.item, self.val, self.deep = item, val, 1 + max(item.deep if item else 0, val.deep if val else 0)
        self.holds = bool(obj or keys) or keys is None or item is not None and item.own or val is not None and val.own
        self.own = more or self.holds or any(map(_NAME_CHAR.search, text))


_ANY = None
_ANY = _Value(more=True, open=True, keys=None, obj=3)
_ANY.item, _ANY.val, _ANY.deep = _ANY, _ANY, 0
_OUTSIDE = _Value(open=True)                  # a value of the conversation, or undefined
_NUMBER = _Value(kind="n")
_TEXT = _Value(more=True, kind="s")           # a string the reader does not compute


def _flat(v: _Value) -> _Value:
    """v with every level of its lists and dicts as one: a value of the conversation, a string or a key that any of them
    holds, or a list or dict of such values, however deep. _ANY where one holds text that the reader does not compute."""
    text, keys, obj, via, left = set(), set(), 0, False, [v]
    while left:
        v = left.pop()
        if v.more or v.keys is None or len(text | v.text) > MAX_TEXTS or len(keys | v.keys) > MAX_TEXTS:
            return _ANY
        text, keys, obj, via = text | v.text, keys | v.keys, obj | v.obj, via or v.via
        left += () if v.flat else (p for p in (v.item, v.val) if p is not None)
    out = _Value(frozenset(text), open=True, keys=frozenset(keys), obj=obj, via=via)
    out.item = out.val = out
    out.flat = out.holds = True
    out.own = out.own or any(map(_NAME_CHAR.search, text))
    return out


def _join(a: "_Value | None", b: "_Value | None") -> "_Value | None":
    """A value that may be a or b: a itself when b adds nothing to it."""
    if a is b or b is None or a is _ANY:
        return a
    if a is None or b is _ANY:
        return b
    if a.flat or b.flat:
        a, b = (a, b) if a.flat else (_flat(a), b)
        b = b if a is _ANY or b.flat else _flat(b)
        if a is _ANY or b is _ANY:
            return _ANY
        if b.text <= a.text and b.keys <= a.keys and b.obj | a.obj == a.obj and a.via >= b.via:
            return a
        return _flat(_Value(a.text | b.text, open=True, keys=a.keys | b.keys, obj=a.obj | b.obj, via=a.via or b.via))
    more, text = a.more or b.more, a.text if b.text <= a.text else a.text | b.text
    if len(text) > MAX_TEXTS:
        more, text = True, a.text
    keys = a.keys if a.keys is None or b.keys is not None and b.keys <= a.keys else b.keys and a.keys | b.keys
    if keys and len(keys) > MAX_TEMPLATE_VALUES:
        keys = None
    item, val = _join(a.item, b.item), _join(a.val, b.val)
    open_, obj, kind = a.open or b.open, a.obj | b.obj, a.kind if a.kind == b.kind else ""
    lit = a.lit if type(a.lit) is type(b.lit) and a.lit == b.lit else None
    table, via = a.table and b.table, a.via or b.via
    if text is a.text and more == a.more and open_ == a.open and keys is a.keys and item is a.item and val is a.val and \
            obj == a.obj and kind == a.kind and lit is a.lit and table == a.table and via == a.via:
        return a
    return _Value(text, more, open_, item, keys, val, obj, kind, lit, table, via)


def _add(keys: "set | None", more) -> "set | None":
    """keys with more added; None, any key, past MAX_TEMPLATE_VALUES."""
    if keys is None or more is None:
        return None
    keys.update(more)
    return keys if len(keys) <= MAX_TEMPLATE_VALUES else None


def _outside(v: _Value) -> _Value:
    """v, or a value from outside: what a name, an attribute or an item is
    that a statement gives v, as the statement may not have run."""
    return v if v.open else _Value(v.text, v.more, True, v.item, v.keys, v.val, v.obj, v.kind, v.lit, v.table, v.via)


def _characters(v: _Value) -> "_Value | None":
    """What one character of the strings v may be is."""
    chars = frozenset().union(*v.text)
    return _TEXT if v.more or len(chars) > MAX_TEXTS else _Value(chars, kind="s") if any(map(_NAME_CHAR.search, chars)) else None


def _literal(x) -> "_Value | None":
    """The value of a string, an int or a tuple of strings; None for anything
    else, and for a tuple of more than MAX_LITERAL characters."""
    if type(x) is str:
        return _Value(frozenset((x,)), kind="s", lit=x) if len(x) <= MAX_LITERAL else _TEXT
    if type(x) is int:
        return _Value(kind="n", lit=x) if abs(x) < 1 << 30 else _NUMBER
    if type(x) is tuple and all(type(p) is str for p in x) and sum(map(len, x)) + len(x) <= MAX_LITERAL:
        item = None
        for p in x:
            item = _join(item, _literal(p))
        return _Value(item=item, kind="l", lit=x)
    return None


def _folded(name: str, v, args: list) -> "_Value | None":
    """Filter name, or method ".name", computed on literal v, or None: where
    it raises, and where it would build more than 64 times MAX_LITERAL."""
    base = name.lstrip(".")
    f = _JINJA_FOLDS.get(name) or _JINJA_FOLDS.get(base)
    if f is None or type(v) is int or type(v) is tuple and base not in _TUPLE_FOLDS or \
            base == "format" and any(type(p) is tuple for p in args):  # a list is written with [], not ()
        return None
    size = sum(len(p) if type(p) is str else sum(map(len, p)) + len(p) if type(p) is tuple else 0 for p in args)
    if base in ("replace", "join") and (size + 1) * (len(v) + 1) > 64 * MAX_LITERAL or \
            base in _JINJA_WIDE and any(type(p) is int and p > MAX_LITERAL for p in args):
        return None
    try:
        r = f(v, *args)
    except (TypeError, ValueError, IndexError, KeyError, AttributeError, OverflowError):
        return None
    return _literal(r)


def jinja_literal(s: str) -> str:
    """The value of a string token, its escapes decoded as Jinja's lexer
    does."""
    s = s[1:-1] if len(s) > 1 and s[-1] == s[0] else s[1:]
    if "\\" not in s:
        return s
    try:
        return s.encode("ascii", "backslashreplace").decode("unicode-escape")
    except UnicodeDecodeError:
        return s


def _identifier(name: str) -> str:
    """The variable, parameter or macro that name is: Jinja compiles a
    template to Python, which reads the ligature in "\ufb01n" as "fi"."""
    return name if name.isascii() else unicodedata.normalize("NFKC", name)


def template_budget() -> list:
    """The token budget one file's templates share."""
    return [MAX_TEMPLATE_TOKENS]


def spend(budget: list, n: int) -> None:
    """Takes n tokens from a budget."""
    budget[0] -= n
    if budget[0] < 0:
        raise TemplateTooLong


class _Block:
    """One {{ }} or {% %} block: its tokens (kind, text), whether it is a
    statement, and where it starts and ends in the template."""
    __slots__ = ("toks", "statement", "start", "end")

    def __init__(self, toks, statement, start, end):
        self.toks, self.statement, self.start, self.end = toks, statement, start, end


def _captured(text: str, start: int, end: int) -> list:
    """What text[start:end], between two {% %} tags, may be once the spaces at
    its ends are dropped: by a "-" in a tag, and, where no "-" or "+" is in
    it, by a renderer with trim_blocks (the newline after a tag) or
    lstrip_blocks (the spaces that begin the line of a tag). The order is
    fixed, so a reading does not depend on it."""
    body = text[start:end].replace("\r\n", "\n").replace("\r", "\n")
    before, after = text[start - 3:start - 2], text[end + 2:end + 3]
    found = [(body.lstrip() if before == "-" else body, False)]
    if before not in "-+" and body[:1] == "\n":
        found.append((body[1:], True))
    if after == "-":
        return list(dict.fromkeys(t.rstrip() for t, _ in found))
    out = [t for t, _ in found]
    if after != "+":
        for t, new_line in found:
            line = t.rfind("\n") + 1
            if (line or new_line) and t[line:].isspace():
                out.append(t[:line])
    return list(dict.fromkeys(out))


def _jinja_lex(text: str, budget: list) -> list:
    """The blocks of a template, as Jinja's lexer splits them: comments are
    skipped, {% raw %} text is text, and a block ends at its close delimiter
    outside strings and brackets ("}}" in brackets is two "}"). An unclosed
    block runs to the end. Each token takes one from budget, and so does each
    block, so that empty ones are bounded."""
    out, pos, n, left = [], 0, len(text), budget[0]
    while m := _JINJA_OPEN.search(text, pos):
        if m.group() == "{#":
            end = text.find("#}", m.end())
            pos = n if end < 0 else end + 2
            continue
        close, i = ("}}" if m.group() == "{{" else "%}"), m.end()
        if close == "%}" and (r := _JINJA_RAW.match(text, i)):
            end = _JINJA_ENDRAW.search(text, r.end())
            pos = n if end is None else end.end()
            continue
        if (left := left - 1) < 0:
            raise TemplateTooLong
        i += text[i:i + 1] in ("-", "+")  # whitespace control
        toks, depth, end = [], 0, n
        while t := _JINJA_TOKEN.match(text, i):
            if (left := left - 1) < 0:
                raise TemplateTooLong
            i, kind = t.end(), t.lastgroup
            tok = t.group(kind)
            if tok in ("}}", "%}"):
                if tok == close and depth == 0:
                    end = t.start(kind)
                    break
                tok, i = tok[0], t.start(kind) + 1
            if kind == "o" and tok in "([{":
                depth += 1
            elif kind == "o" and tok in ")]}" and depth:
                depth -= 1
            toks.append((kind, jinja_literal(tok) if kind == "s" else tok))
        if toks and toks[-1] in (("o", "-"), ("o", "+")):
            del toks[-1]
        out.append(_Block(toks, close == "%}", m.start(), end + 2))
        pos = end + 2
    budget[0] = left
    return out


class _Reader:
    """Reads a template for what reaches a computed attribute name. run()
    sets escape, the first listed name that does, and unsure, whether a name
    with text of the template in it does that the reader does not know. vars
    maps (the macro a name is set in, or 0; the name) to its _Value, cells a
    key (1, name) to what any dict holds under it, or an attribute (2, name) to what any namespace does, and
    unkeyed is what is stored under keys that are not known. tokens maps each
    special token the renderer passes in to its values (template_escape)."""

    def __init__(self, text: str, budget: list, tokens: "dict | None" = None):
        self.text, self.budget, self.blocks = text, budget, _jinja_lex(text, budget)
        self.size = sum(len(b.toks) + 1 for b in self.blocks)
        self.vars, self.cells, self.unkeyed, self.macros, self.given = {}, {}, None, {}, {}
        self.changes, self.escape, self.unsure, self.changed = False, "", False, False
        self.mutated: "set | None" = set()  # the keys of every dict a mutator is read on; None: any
        self.tables = self.called_any = False  # a table is looked up by a computed key; a value not known is called
        self.toks, self.pos, self.scope, self.sinks, self.unread, self.bodies = [], 0, [], 0, 0, {}
        self.loops = self.loop_ends()
        self.guard, self.literals = None, self.literal_dicts()  # (key, table) of the "if key in table" right before this block
        for name, vals in (_UNKNOWN_TOKENS if tokens is None else tokens).items():
            for x in vals:
                self.given[name] = _join(self.given.get(name), _TEXT if x is None else _literal(x) or _ANY)

    def run(self) -> None:
        """Reads the template until nothing grows, each reading after the
        first taking its tokens from the budget again. With no computed name
        in it one reading is enough."""
        while True:
            self.read()
            if not self.sinks and not self.unread or self.escape:
                return
            if not self.changed:
                self.unsure = self.unsure or bool(self.unread)
                return
            self.charge(self.size)

    def charge(self, n: int) -> None:
        spend(self.budget, n)

    def read(self) -> None:
        """One reading of every block."""
        self.changed, self.sinks, self.unread, self.scope = False, 0, 0, []
        for n, b in enumerate(self.blocks):
            self.toks, self.pos = b.toks, 0
            while self.scope and type(self.scope[-1]) is tuple and self.scope[-1][1] == n:
                self.scope.pop()
            self.guard = self.guarded(n)
            try:
                if b.statement:
                    self.statement(n)
                else:
                    self.tuple()
                if self.pos < len(self.toks):
                    raise _NotJinja
            except _NotJinja:
                self.unread += 1
            except RecursionError:
                raise TemplateTooLong from None

    def refused(self) -> bool:
        """Whether Jinja refuses the template, whatever it renders: Jinja parses all of it before it runs any, so one
        syntax error anywhere, also in a branch that is never taken, is enough. Three exact forms count, each an
        error in every release of Jinja 2 and 3, and nothing else the reader cannot parse: a "$" in a block outside
        strings, which is no character of Jinja's; a "." where the expression of a {{ }} starts; and, in a {{ }}, set,
        if or elif, a string with a name after it that is no operator. A template with a {% raw %} never counts, as
        releases differ in where one ends, and what looks like a block in it is text."""
        if _JINJA_ANY_RAW.search(self.text):
            return False
        for b in self.blocks:
            if ("o", "$") in b.toks or not b.statement and b.toks[:1] == [("o", ".")]:
                return True
            if (not b.statement or b.toks[:1] and b.toks[0] in (("n", "set"), ("n", "if"), ("n", "elif"))) and any(
                    a[0] == "s" and k == "n" and w not in _JINJA_AFTER_STRING for a, (k, w) in zip(b.toks, b.toks[1:])):
                return True
        return False

    def literal_dicts(self) -> dict:
        """The names whose only binding in the template is one {% set NAME = {...} %} outside every other statement, and
        the number of that block: from there on the name is that dict. In a branch, a loop or a macro, or before the
        block, the name may be what the renderer passes in."""
        bound, dicts, depth = {}, {}, 0
        for n, b in enumerate(self.blocks):
            kw = b.toks[0][1] if b.statement and b.toks and b.toks[0][0] == "n" else ""
            if kw.startswith("end"):
                if kw[3:] not in _JINJA_PAIRED:
                    return {}
                depth -= 1
            eq = b.toks.index(("o", "=")) if kw == "set" and ("o", "=") in b.toks else len(b.toks)
            if kw in ("set", "for", "with", "macro", "call", "import", "from"):
                for w in {_identifier(w) for k, w in b.toks[1:eq] if k == "n"}:
                    bound[w] = bound.get(w, 0) + 1
            if kw == "set" and eq == 2 and not depth and b.toks[3:4] == [("o", "{")] and b.toks[-1] == ("o", "}"):
                dicts[_identifier(b.toks[1][1])] = n
            depth += kw in _JINJA_PAIRED and (kw != "set" or eq == len(b.toks))
        return {w: n for w, n in dicts.items() if bound[w] == 1}

    def loop_ends(self) -> dict:
        """For the number of each {% for %}, that of the {% else %} or {% endfor %} where its names end, or nothing when
        the tags are not all known and nested as Jinja asks for: then a loop's names are read as names of the template.
        So they are when a {% block %} stands in a loop, as a block does not see the loop's names."""
        ends, open_ = {}, []
        for n, b in enumerate(self.blocks):
            if not b.statement:
                continue
            kw = b.toks[0][1] if b.toks and b.toks[0][0] == "n" else ""
            if kw.startswith("end"):
                if not open_ or open_[-1][0] != kw[3:]:
                    return {}
                start = open_.pop()[1]
                if kw == "endfor":
                    ends.setdefault(start, n)
            elif kw == "else" and open_ and open_[-1][0] == "for":
                ends.setdefault(open_[-1][1], n)
            elif kw == "block" and any(tag == "for" for tag, _ in open_):
                return {}
            elif kw in _JINJA_PAIRED and (kw != "set" or ("o", "=") not in b.toks):
                open_.append((kw, n))
            elif kw not in _JINJA_SINGLE:
                return {}
        return ends if not open_ else {}

    def guarded(self, n: int) -> "tuple[str, str] | None":
        """(key, table) when block n is a {{ }}, set or if right after {% if key in table %} or the same elif, both of
        them plain names, alone or followed by "and" conditions: there table[key] is a value of the table and never an
        attribute, as Jinja asks for the item first. Nothing stands between the test and the lookup, so neither name
        can have changed."""
        if not n or self.blocks[n].statement and self.blocks[n].toks[:1] not in ([("n", "set")], [("n", "if")]):
            return None
        b = self.blocks[n - 1]
        t, depth = b.toks, 0
        if not b.statement or len(t) < 4 or t[0] not in (("n", "if"), ("n", "elif")) or t[2] != ("n", "in") or \
                t[1][0] != "n" or t[3][0] != "n" or len(t) > 4 and t[4] != ("n", "and"):
            return None
        for kind, tok in t[4:]:
            if kind == "o" and tok in "([{":
                depth += 1
            elif kind == "o" and tok in ")]}":
                depth -= 1
            elif not depth and (kind, tok) in (("n", "or"), ("n", "if"), ("n", "else"), ("o", ",")):
                return None
        key, table = _identifier(t[1][1]), _identifier(t[3][1])
        return (key, table) if self.literals.get(table, n) < n - 1 else None

    # Tokens.

    def peek(self, ahead: int = 0) -> tuple:
        p = self.pos + ahead
        return self.toks[p] if p < len(self.toks) else ("", "")

    def take(self, tok: str, kind: str = "o") -> bool:
        """Whether the next token is tok, read past if so."""
        if self.peek() == (kind, tok):
            self.pos += 1
            return True
        return False

    def need(self, tok: str) -> None:
        if not self.take(tok):
            raise _NotJinja

    def name(self) -> str:
        kind, tok = self.peek()
        if kind != "n":
            raise _NotJinja
        self.pos += 1
        return tok

    # What names, attributes and keys hold.

    def store(self, cells: dict, name, v: _Value) -> None:
        old = cells.get(name)
        new = _join(old, v)
        if new is not old:
            cells[name], self.changed = new, True

    def put(self, name: str, v: _Value, scope: "int | None" = None) -> None:
        """Gives name the value v in the macro being read, as a macro's names
        are its own, or in the loop around that has it as its variable."""
        name = _identifier(name)
        if scope is None:
            scope = 0
            for s in reversed(self.scope):
                if type(s) is not tuple or name in s[2]:
                    scope = s if type(s) is not tuple else s[0]
                    break
        self.store(self.vars, (scope, name), v)

    def var(self, name: str) -> "_Value | None":
        """What name holds here, in any macro around; None when no statement
        sets it. The variable of a loop around hides the same name outside the loop, but not for a macro made in the loop,
        which old releases of Jinja do not show it."""
        v, macro = None, False
        self.charge(len(self.scope))
        for s in reversed(self.scope):
            if type(s) is not tuple:
                v, macro = _join(v, self.vars.get((s, name))), True
            elif name in s[2]:
                v = _join(v, self.vars.get((s[0], name)))
                if not macro:
                    return v
        return _join(v, self.vars.get((0, name)))

    def cell(self, v: _Value, name: str) -> _Value:
        """What is under key or attribute name of dict or namespace v."""
        out = _join(self.cells.get((1, name)) if v.obj & 1 else None, self.cells.get((2, name)) if v.obj & 2 else None)
        out = _join(out, self.unkeyed if v.keys is None else v if v.flat else None)
        return _outside(out) if out else _OUTSIDE

    # Statements.

    def statement(self, n: int) -> None:
        kw = self.name()
        if kw == "set":
            target = self.target()
            if self.take("="):
                v = self.tuple()
            else:
                v = self.body(n, "endset")
                while self.take("|"):
                    v = self.filtered(v)
            self.assign(target, v)
        elif kw == "for":
            target = self.target()
            if not self.take("in", "n"):
                raise _NotJinja
            v = self.tuple(cond=False)
            if n in self.loops:  # what is read above is outside the loop
                self.scope.append((n + 1, self.loops[n], frozenset(self.targets(target))))
            self.assign(target, self.each(v))
            if self.take("if", "n"):
                self.expr()
            # After a comma the word is an item of the tuple, or not, as the
            # version of Jinja has it.
            if self.take("recursive", "n") or self.peek(-1) == ("n", "recursive"):
                v = _join(v, self.vars.get((0, "loop()")))
            item = self.each(v)
            self.put("loop item", item, 0)
            self.assign(target, item)
        elif kw == "with":
            while self.pos < len(self.toks):
                target = self.target()
                self.need("=")
                self.assign(target, self.expr())
                if not self.take(","):
                    break
        elif kw == "macro":
            name = _identifier(self.name())
            self.scope.append(n + 1)
            params = self.params()
            if n + 1 not in self.macros.setdefault(name, {}):
                self.macros[name][n + 1], self.changed = (params, self.body(n, "endmacro")), True
        elif kw == "call":
            if self.peek() == ("o", "("):
                for p in self.params():
                    self.put(p, self.vars.get((0, "caller()"), _OUTSIDE))
            self.expr()
        elif kw == "filter":
            v = self.filtered(_TEXT)
            while self.take("|"):
                v = self.filtered(v)
        elif kw in ("import", "from"):  # a loader's templates are not read
            for kind, tok in self.toks:
                if kind == "n":
                    self.put(tok, _ANY)
            self.pos = len(self.toks)
        elif kw in ("block", "endblock", "endset", "endcall", "endmacro"):  # they may repeat a name
            self.pos = len(self.toks)
            if kw == "endmacro" and self.scope:
                self.scope.pop()
        elif self.pos < len(self.toks):  # if, elif, do, autoescape, include; else and the end tags have no more
            self.tuple()

    def target(self) -> "str | tuple | list":
        """What a {% set %}, {% for %} or {% with %} assigns: a name; (x,)
        for ns.x; or a list of these, each of which gets an item of the
        value: "a, b", "a," and "(a,)" are lists."""
        out, many = [], False
        while not out or many and self.peek() not in (("", ""), ("o", ")")):
            if self.take("("):
                out.append(self.target())
                self.need(")")
            else:
                name = self.name()
                out.append((self.name(),) if self.take(".") else name)
            if not (many := self.take(",")):
                break
        return out if many or len(out) > 1 else out[0]

    def targets(self, target: "str | tuple | list") -> list:
        """The names a target sets."""
        return [_identifier(target)] if type(target) is str else [n for t in target for n in self.targets(t)] if type(target) is list else []

    def assign(self, target: "str | tuple | list", v: _Value) -> None:
        if type(target) is str:
            self.put(target, v)
        elif type(target) is tuple:
            self.store(self.cells, (2, target[0]), v)
        else:
            v = self.each(v)
            for part in target:
                self.assign(part, v)

    def params(self) -> dict:
        """The parameters of a macro or {% call %}, in order, each set to its
        default."""
        params = {}
        self.need("(")
        while not self.take(")"):
            params[name := _identifier(self.name())] = None
            if self.take("="):
                self.put(name, self.expr())
            if not self.take(","):
                self.need(")")
                break
        return params

    def body(self, n: int, end: str) -> _Value:
        """The text block n holds up to its end tag: known when no code is in
        it, as each of the strings that _captured gives."""
        if n not in self.bodies:
            b = self.blocks[n + 1] if n + 1 < len(self.blocks) else None
            v = _TEXT
            if b and b.statement and b.toks[:1] == [("n", end)] and "{" not in self.text[self.blocks[n].end:b.start]:
                v = None
                for t in _captured(self.text, self.blocks[n].end, b.start):
                    v = _join(v, _literal(t))
            self.bodies[n] = _outside(v)
        return self.bodies[n]

    # Expressions, loosest binding first.

    def tuple(self, cond: bool = True) -> _Value:
        """An expression, or several parted by commas, which are a tuple."""
        v = self.expr(cond)
        if self.peek() != ("o", ","):
            return v
        items = [v]
        while self.take(",") and self.peek() not in (("", ""), ("o", ")")):
            items.append(self.expr(cond))
        return self.listed(items)

    def expr(self, cond: bool = True) -> _Value:
        """x if c else y; without its else it may be undefined."""
        v = self.logic()
        while cond and self.take("if", "n"):
            self.logic()
            v = _join(v, self.logic() if self.take("else", "n") else _OUTSIDE)
        return v

    def logic(self) -> _Value:
        """x and y, x or y: one of its operands."""
        v = self.compare()
        while self.take("and", "n") or self.take("or", "n"):
            v = _join(v, self.compare())
        return v

    def compare(self) -> _Value:
        test = False
        while self.take("not", "n"):
            test = True
        v = self.math(1)
        while True:
            kind, tok = self.peek()
            if kind == "o" and tok in _JINJA_COMPARE or (kind, tok) == ("n", "in"):
                self.pos += 1
            elif (kind, tok) == ("n", "not") and self.peek(1) == ("n", "in"):
                self.pos += 2
            else:
                return _NUMBER if test else v
            self.math(1)
            test = True

    def math(self, level: int) -> _Value:
        if level > 4:
            return self.unary()
        v = self.math(level + 1)
        while True:
            kind, op = self.peek()
            if kind != "o" or _JINJA_LEVEL.get(op) != level:
                return v
            self.pos += 1
            v = self.operate(op, v, self.math(level + 1))

    def operate(self, op: str, a: _Value, b: _Value) -> _Value:
        """a op b. Where the type of neither is known, + and * and % may
        build a string from values of outside: a name spliced from their
        characters fails closed too."""
        if op == "-" and a.own:  # {'k': 1}.keys() - ...: a set of keys
            return _ANY
        number = _outside(_NUMBER) if a.open or b.open else _NUMBER
        if type(a.lit) is type(b.lit) is int and op in _JINJA_INTS and (b.lit or op not in ("//", "%")):
            v = _literal(_JINJA_INTS[op](a.lit, b.lit))
            return _outside(v) if number.open else v
        if op in ("-", "/", "//", "**"):
            return number
        if op != "~" and "n" in (a.kind, b.kind) and not a.own and not b.own:
            return number if a.kind == b.kind or op != "*" else _outside(a if b.kind == "n" else b)
        if a is _ANY or b is _ANY:
            return _ANY
        if op == "%":
            known = a.lit is not None and b.lit is not None and _folded(
                "format", a.lit, list(b.lit) if type(b.lit) is tuple else [b.lit])
            # Of a tuple each item is an argument, a list is one argument.
            sure = known and not a.open and not b.open and type(b.lit) is not tuple
            return known if sure else _join(known or None, _TEXT)
        if op == "*":
            s, n = (b, a) if a.kind == "n" else (a, b)
            if type(s.lit) is str and type(n.lit) is int and len(s.lit) * n.lit <= MAX_LITERAL:
                return _join(_literal(s.lit * n.lit), _TEXT if s.open or n.open else None)
            return _Value(more=bool(s.text) or s.more or n.kind != "n", open=True, item=_join(a.item, b.item), kind=s.kind)
        if op == "+" and "l" in (a.kind, b.kind) and not (a.text or a.more or b.text or b.more):
            whole = type(a.lit) is type(b.lit) is tuple and _literal(a.lit + b.lit)
            return _Value(open=a.open or b.open, item=_join(a.item, b.item), kind="l", lit=whole and whole.lit or None)
        # Strings: each pair of those they may be, and more when one may be
        # anything else.
        more, sides = False, []
        for v in (a, b):
            known = frozenset((str(v.lit),)) if op == "~" and type(v.lit) is int else v.text
            more = more or v.more or v.open or not known or v.holds
            sides.append(known | {""} if v.open else known)
        few = len(sides[0]) * len(sides[1]) <= MAX_TEMPLATE_VALUES
        pairs = frozenset(x + y for x in sides[0] for y in sides[1]) if few else frozenset()
        text = frozenset(s for s in pairs if len(s) <= MAX_LITERAL)
        out = _Value(text, more or not text or len(text) < len(pairs), kind="s", lit=next(iter(text)) if len(text) == 1 else None)
        return out if op == "~" or a.item is b.item is None else _join(out, _Value(open=True, item=_join(a.item, b.item)))

    def unary(self) -> _Value:
        """An operand and what follows it. A sign is applied before filters
        and tests, and after the rest: -x.y|f is (-(x.y))|f."""
        sign, start = 1, self.pos
        while self.peek() in (("o", "-"), ("o", "+")):
            sign = -sign if self.take("-") else self.take("+") and sign
        signed = self.pos > start
        v = self.postfix(self.primary())
        if signed:
            number = _literal(sign * v.lit) if type(v.lit) is int else _NUMBER
            v = _outside(number) if v.open else number
        return self.filters(v)

    def primary(self) -> _Value:
        kind, tok = self.peek()
        self.pos += 1
        if kind == "s":
            parts = [tok]
            while self.peek()[0] == "s":  # adjacent strings are one
                parts.append(self.peek()[1])
                self.pos += 1
            return _literal("".join(parts)) if sum(map(len, parts)) <= MAX_LITERAL else _TEXT
        if kind == "d":
            try:
                return _literal(int(tok.replace("_", ""), 0)) if len(tok) < 32 else _NUMBER
            except ValueError:
                return _NUMBER
        if kind == "f" or kind == "n" and tok in _JINJA_CONSTS:
            return _NUMBER
        if kind == "n":  # "if" and "in" are names too where an operand stands
            return self.read_name(_identifier(tok))
        if (kind, tok) == ("o", "("):
            if self.take(")"):
                return _Value(kind="l")
            v = self.tuple()
            self.need(")")
            return v
        if (kind, tok) == ("o", "["):
            items = []
            while not self.take("]"):
                items.append(self.expr())
                if not self.take(","):
                    self.need("]")
                    break
            return self.listed(items)
        if (kind, tok) == ("o", "{"):
            return self.dict()
        raise _NotJinja

    def listed(self, items: list) -> _Value:
        """The list or tuple of items."""
        lits = tuple(v.lit for v in items)
        if all(type(x) is str for x in lits) and not any(v.open for v in items) and (v := _literal(lits)):
            return v
        item = None
        for v in items:
            item = _join(item, v)
        return _Value(item=item, kind="l")

    def dict(self) -> _Value:
        """{k: v, ...}, the "{" read."""
        keys, val, plain = set(), None, True  # keys None: any
        while not self.take("}"):
            key = self.expr()
            self.need(":")
            v = self.expr()
            val = _join(val, v)
            plain = plain and not (v.more or v.item is not None or v.val is not None or v.obj or v.keys)
            for s in key.text:
                self.store(self.cells, (1, s), v)
            if key.text and not key.more and not key.open:
                keys = _add(keys, key.text)
            else:
                keys, new = None, _join(self.unkeyed, v)
                if new is not self.unkeyed:
                    self.unkeyed, self.changed = new, True
            if not self.take(","):
                self.need("}")
                break
        return _Value(keys=keys if keys is None else frozenset(keys), val=val, obj=1, table=plain)

    def read_name(self, name: str) -> _Value:
        """The value of a name, a call of it read with it when the name is
        one of Jinja's or a macro."""
        v = self.var(name)
        if v is None and self.take("("):
            return self.called(name, self.args())
        if v is None and name == "loop" and self.peek() == ("o", ".") and (got := self.loop(self.peek(1)[1])):
            return got
        if v is None and name == "dict" and self.peek() == ("o", ".") and self.peek(1)[1] in ("from_keys", "fromkeys") and \
                self.peek(2) == ("o", "("):  # Jinja's dict has the second alone
            self.pos += 3
            args = self.args()
            if not any(a.own for _, a in args):
                return _OUTSIDE
            return self.paired(args[0][1]) if len(args) == 1 and not args[0][0] and not self.changes else _ANY
        if name in self.macros:  # kept under another name: its calls are not seen
            for scope, (params, _) in self.macros[name].items():
                self.charge(1 + len(params))
                for p in params:
                    self.put(p, _ANY, scope)
            return _ANY
        if name in _JINJA_GLOBALS:
            if name in ("caller", "loop"):
                self.put(name + "()", _ANY, 0)
            return _ANY
        given = self.given.get(name) or name.endswith("_token") and self.given.get(ANY_TOKEN) or None
        if v is None:
            return given or _OUTSIDE
        return _outside(_join(v, given))

    def loop(self, attr: str) -> "_Value | None":
        """loop.attr read past, or None when it is none of the loop's own."""
        if attr in _LOOP_NUMBERS:
            self.pos += 2
            if attr == "changed" and self.take("("):
                self.args()
            return _NUMBER
        if attr in ("previtem", "nextitem"):
            self.pos += 2
            return _outside(self.vars.get((0, "loop item"), _OUTSIDE))
        if attr == "cycle" and self.peek(2) == ("o", "("):
            self.pos += 3
            v = None
            for kw, x in self.args():
                v = _join(v, x if not kw else _ANY)
            return v or _OUTSIDE
        return None

    def args(self) -> list:
        """The arguments of a call, the "(" read: the keyword of each ("" for
        none, or "*" or "**") and its value. A keyword that Python reads as
        another (_identifier) is there as both, as it depends on the call's
        other keywords whether Python reads it."""
        out = []
        while not self.take(")"):
            kw = "**" if self.take("**") else "*" if self.take("*") else ""
            if not kw and self.peek()[0] == "n" and self.peek(1) == ("o", "="):
                kw = self.name()
                self.pos += 1
            out.append((kw, self.expr()))
            if _identifier(kw) != kw:
                out.append((_identifier(kw), out[-1][1]))
            if not self.take(","):
                self.need(")")
                break
        return out

    def called(self, name: str, args: list) -> _Value:
        """A call of a name no statement sets."""
        starred = any(kw in ("*", "**") for kw, _ in args)
        if name in self.macros:
            out = None
            for scope, (params, text) in self.macros[name].items():
                out = _join(out, text)
                self.charge(1 + len(params))
                for p in params if starred else ():
                    self.put(p, _ANY, scope)
                pos = iter(params)
                for kw, v in args:
                    if (p := kw or next(pos, "")) in params:
                        self.put(p, v, scope)
            return out
        if name == "range":
            return _Value(item=_NUMBER, kind="l")
        if name == "raise_exception":  # what transformers gives a template to stop with
            return _OUTSIDE
        if name in ("dict", "namespace"):
            keys, val, made = set(), None if name == "dict" else _ANY, 1 if name == "dict" else 2
            obj = made
            for kw, v in args:
                if kw not in ("", "*", "**"):
                    self.store(self.cells, (made, kw), v)
                    keys, val = _add(keys, (kw,)), _join(val, v)
                elif kw == "*" or v is _ANY or self.changes:
                    return _ANY  # what is not known
                elif v.item is not None and v.item.own:
                    return self.paired(v) if name == "dict" and len(args) == 1 and not kw else _ANY
                else:  # a dict: what it holds is stored where it was made
                    keys, val, obj = _add(keys, v.keys), _join(val, v.val), obj | v.obj
            return _Value(keys=keys if keys is None else frozenset(keys), val=val, obj=obj)
        if name in ("caller", "loop"):
            for _, v in args:
                self.put(name + "()", _ANY if starred else v, 0)
            return _TEXT
        return _ANY if name in _JINJA_GLOBALS or any(v.own for _, v in args) else _OUTSIDE

    def paired(self, v: _Value) -> _Value:
        """The dict of the pairs in v, or of the keys in it (dict.fromkeys): what v holds, and what that holds, is a key or
        a value of it."""
        got = _join(self.each(v), self.each(self.each(v)))
        return _ANY if got.more else _flat(_Value(open=True, keys=got.keys and got.keys | got.text, val=got, obj=1))

    def postfix(self, v: _Value) -> _Value:
        """What follows an operand: .name, [...] and calls."""
        while True:
            if self.take("."):
                kind, name = self.peek()
                self.pos += 1
                if kind == "d":
                    v = self.item(v, _NUMBER)
                elif kind != "n":
                    raise _NotJinja
                else:
                    v = self.method(v, name, self.args()) if self.take("(") else self.attr(v, name)
            elif self.take("["):
                v = self.subscript(v)
            elif self.take("("):
                if v.via or v is _ANY and self.tables:
                    self.lookedup()
                self.called_any = self.called_any or v is _ANY
                v = _ANY if any(a.own for _, a in self.args()) or v.own else _OUTSIDE
            else:
                return v

    def filters(self, v: _Value) -> _Value:
        """The filters and tests after an operand, and what follows those."""
        while True:
            if self.take("|"):
                v = self.filtered(v)
            elif self.take("is", "n"):
                self.take("not", "n")
                self.name()
                while self.take("."):
                    self.name()
                kind, tok = self.peek()
                if self.take("("):
                    self.args()
                elif kind in ("s", "d", "f") or kind == "o" and tok in "[{" or kind == "n" and tok not in (
                        "and", "or", "else"):
                    self.postfix(self.primary())
                v = _NUMBER
            elif self.peek() in (("o", "."), ("o", "["), ("o", "(")):
                v = self.postfix(v)
            else:
                return v

    def sink(self, v: _Value, strict: bool = False) -> None:
        """v is read as an attribute name, or as a format string: only a
        string is either. Where strict, a value from outside fails closed too, and a list or a dict. A subscript and
        str.format take one, as real templates have messages[i]: a name or a
        format that the conversation holds is not the template's."""
        self.charge(len(v.text))
        self.unsure = self.unsure or v.more or strict and (v.holds or not v.text and type(v.lit) is not int)
        for s in v.text:
            self.listed_name(s)

    def listed_name(self, name: str) -> None:
        if not self.escape and len(name) <= MAX_LITERAL and (m := TEMPLATE_ESCAPE.search(name) or _JINJA_LISTED.match(name)):
            self.escape = m.group()

    def opaque(self, v: _Value) -> bool:
        """Whether what is read out of v is not known: v is not, or the
        template changes lists or dicts in place and v may be one."""
        return v is _ANY or self.changes and v.kind not in ("s", "n")

    def lookedup(self) -> None:
        """A value that may be an attribute of a table (_Value.via) is read as an object: called, or asked for an
        attribute, an item or a name. A call of it may be dict.update on the table, which gives it a value the
        reader never saw, so it is a change in place of any dict, and the reader is unsure."""
        self.unsure = True
        if not self.changes:
            self.changes = self.changed = True
        if self.mutated is not None:
            self.mutated, self.changed = None, True

    def attr(self, v: _Value, name: str) -> _Value:
        """v.name"""
        self.listed_name(name)
        if v.via:
            self.lookedup()
        plain = v is not _ANY and name.startswith("__") and name.endswith("__") and name not in _DUNDERS
        if name in _JINJA_MUTATORS or name.startswith("__") and not plain:
            if not self.changes:
                self.changes = self.changed = True
            # A dict that has other keys than the one it is read on is not that one: a value keeps the keys of
            # the dict literal it came from, and a name that may hold two has the keys of both. A dict with no
            # key written (`{}`) is any, as a name that holds it and a table has the table's keys alone.
            hit = None if v is _ANY or v.flat or v.obj and not v.keys else v.keys if v.obj else frozenset()
            if self.mutated is not None and (hit is None or not hit <= self.mutated):
                self.mutated, self.changed = _add(self.mutated, hit), True
        if name in ("format", "format_map"):  # its fields read attributes
            self.sinks += v.open or type(v.lit) is not str
            self.sink(_Value(v.text, v.more, v.open))  # a string's: a list or a dict has no such method
        if self.opaque(v) or name[:1] == "_" and not plain:  # undefined_name._undefined_name is the name, as a string
            return _ANY
        if name in _DICT_READS and v.obj & 1 and not v.more:
            return _outside(_join(self.cell(v, name), v))  # kept, not called: a call of it gives what the dict holds
        # A method kept, not called; a namespace alone has none, only fields.
        fields = v.obj == 2 and v.item is None and not v.more and not v.text
        if name in _JINJA_METHODS and (v.own and not fields or name in _JINJA_TEXTS):
            return _ANY
        return self.cell(v, name) if v.obj else _OUTSIDE

    def each(self, v: _Value) -> _Value:
        """What iterating v gives."""
        if self.opaque(v) and v.item is not _NUMBER:
            return _ANY
        out = v.item
        if v.keys is None or v.keys:
            out = _join(out, _TEXT if v.keys is None else _Value(v.keys, kind="s"))
        out = _join(out, _characters(v))
        return _outside(out) if out else _OUTSIDE

    def item(self, v: _Value, i: _Value) -> _Value:
        """v[i]"""
        self.charge(len(i.text))
        if v.via:
            self.lookedup()
        if type(i.lit) is str and not i.open:
            return self.attr(v, i.lit)
        if self.opaque(v):
            return _ANY
        out = None
        if type(i.lit) is int and type(v.lit) in (str, tuple):
            if -len(v.lit) <= i.lit < len(v.lit):
                out = _literal(v.lit[i.lit])
            if not v.open and not i.open:
                return out or _OUTSIDE
        out = _join(_join(_join(out, v.item), v.val), _characters(v))
        for s in i.text:
            out = _join(out, self.attr(v, s))
        return _outside(out) if out else _OUTSIDE

    def subscript(self, v: _Value) -> _Value:
        """v[...], the "[" read."""
        if self.peek()[0] == "s" and self.peek(1) == ("o", "]"):  # x['name'], by far the most
            self.pos += 2
            return self.attr(v, self.peek(-2)[1])
        parts, sliced, count, start = [None], False, 0, self.pos
        # table[key] right after {% if key in table %}: the "[" is read, the name before it is the whole of v
        safe = self.guard and start > 1 and self.toks[start - 2][0] == "n" and \
            self.toks[start - 3:start - 2] != [("o", ".")] and self.peek()[0] == "n" and self.peek(1) == ("o", "]") and \
            (_identifier(self.peek()[1]), _identifier(self.toks[start - 2][1])) == self.guard
        while not self.take("]"):
            if self.take(":"):
                sliced = True
                parts.append(None)
            elif self.take(","):
                count += 1
            elif self.pos < len(self.toks):
                parts[-1] = self.expr()
                count += 1
            else:
                raise _NotJinja
        if v.via:
            self.lookedup()
        if sliced:
            return self.slice(v, parts)
        i = parts[0] if count == 1 and parts[0] else _NUMBER  # x[a, b]: a tuple is no name
        # A name in it that holds a number now may hold text in a later reading.
        self.sinks += any(kind == "n" for kind, _ in self.toks[start:self.pos])
        if safe and (got := self.table(v, member=True)) is not None:
            for s in i.text:
                self.listed_name(s)
            return got
        if i.more and (got := self.table(v)) is not None:
            self.charge(len(i.text))
            for s in i.text:  # the key may hold a listed name beside what the reader does not compute
                self.listed_name(s)
            return got
        self.sink(i)
        return _ANY if i.more else self.item(v, i)

    def table(self, v: _Value, member: bool = False) -> "_Value | None":
        """What v[key] gives for any key, when v is a dict or namespace that the template made and its values are
        plain: strings of the template, and values of the conversation (B682). It is one of those values, so it is
        read as that, and a key built from the template's text is not an attribute name of anything the reader
        does not see: it can reach an attribute of the table itself, and what is then done with that attribute is
        checked at its own step (a key or an attribute name it takes is read as any other). None where the table
        could hold more: a template that changes a dict in place, a value that holds text the reader does not
        compute, a list or a dict (a second step), or a value that is not a table the template made. member: the key is
        known to be one of the table's (guarded), so the value is one of the table's own, also a list or a dict."""
        if v is _ANY or not v.obj or v.more or v.text:
            return None
        if self.changes and (self.mutated is None or v.flat or not v.keys or v.keys & self.mutated):
            return None  # a dict that may be this one is changed in place
        if member:
            return _outside(_join(v.val, v.item) or _OUTSIDE)
        for part in (v.val, v.item) if not v.table else ():
            if part is not None and (part is _ANY or part.more or part.item is not None or part.val is not None or
                                     part.obj or part.keys):
                return None
        out = _outside(_join(v.val, v.item) or _OUTSIDE)
        self.tables = True
        if self.called_any:  # a value the reader does not know was called: it may be the attribute of this table
            self.lookedup()
        return out if out.via else _Value(out.text, out.more, out.open, out.item, out.keys, out.val, out.obj, out.kind,
                                          out.lit, out.table, True)

    def slice(self, v: _Value, bounds: list) -> _Value:
        if self.opaque(v):
            return _ANY
        out = None
        if type(v.lit) in (str, tuple) and len(bounds) < 4 and all(b is None or type(b.lit) is int for b in bounds):
            try:
                out = _literal(v.lit[slice(*(b and b.lit for b in bounds))])
            except ValueError:  # a step of 0
                pass
            if out and not v.open and not any(b and b.open for b in bounds):
                return out
        more = v.more
        self.charge(len(v.text))
        if v.text and type(v.lit) is not str:  # each string it may be, cut alike
            fixed = len(bounds) < 4 and all(b is None or type(b.lit) is int and not b.open for b in bounds)
            for s in v.text:
                cut = _literal(s[slice(*(b and b.lit for b in bounds))]) if fixed and (len(bounds) < 3 or not bounds[2] or bounds[2].lit) else None
                out, more = _join(out, cut), more or cut is None and bool(_NAME_CHAR.search(s))
        else:
            more = more or any(map(_NAME_CHAR.search, v.text))
        return _join(_Value(more=more, open=True, item=v.item, kind=v.kind), out)

    def pairs(self, v: _Value) -> _Value:
        """The items of dict v: pairs of a key and a value."""
        if self.opaque(v):
            return _ANY
        if not v.holds:
            return _OUTSIDE
        pair = _join(_TEXT if v.keys is None else _Value(v.keys, open=True, kind="s"), v.val)
        return _Value(open=v.open, item=_Value(item=pair, kind="l"), kind="l")

    def method(self, v: _Value, name: str, args: list) -> _Value:
        """v.name(args)"""
        self.attr(v, name)
        out = None
        if v.obj & 2 or v.obj and name not in _DICT_METHODS:  # what the template put there under that name
            if self.cell(v, name).via:
                self.lookedup()
            if self.cell(v, name).own or any(a.own for _, a in args):
                return _ANY
            out = _OUTSIDE
        if v is _ANY:
            return _ANY
        if name in _DICT_READS and not self.opaque(v) and not any(kw for kw, _ in args):
            if name == "get" and args:  # reads a key, never an attribute
                i = args[0][1]
                for s in i.text if v.obj else ():
                    out = _join(out, self.cell(v, s))
                if v.holds and (i.more or i.open or not i.text):
                    out = _join(_join(out, v.val), self.unkeyed)
                for _, a in args[1:]:
                    out = _join(out, a)
                return _outside(out) if out else _OUTSIDE
            if name == "items":
                return _join(self.pairs(v), out)
            if name == "keys":
                return _join(_Value(open=v.open, item=self.each(v), kind="l"), out)
            if name == "values":
                return _join(_Value(open=v.open, item=v.val, kind="l"), out)
            if name == "copy":
                return _join(v, out)
        return _join(_NUMBER if name in _JINJA_NUMERIC else self.made("." + name, v if self.changes else _Value(v.text, v.more, v.open, kind=v.kind, lit=v.lit), args), out)

    def made(self, name: str, v: _Value, args: list) -> _Value:
        """What filter name, or method ".name", makes of v. A string it may
        compute on literals is known, the rest is not."""
        base, own = name.lstrip("."), v.own
        # x|replace(y, '/'): where it changes x, the result holds a mark that no name has, and it is as it was between the marks
        marks = base == "replace" and len(args) > 1 and not any(kw for kw, _ in args) and not args[1][1].open and \
            type(args[1][1].lit) is str and bool(_JINJA_MARKS.fullmatch(args[1][1].lit))
        if marks and not own and not self.opaque(v):
            return _OUTSIDE
        if base not in _JINJA_TRIMS and base not in _JINJA_TEXTS and base not in _TUPLE_FOLDS:
            return _ANY
        self.charge(len(v.text))
        fixed = not any(kw or a.lit is None or a.open for kw, a in args)  # the arguments are known
        out, missed = None, base in _JINJA_MARKUP and bool(v.text)
        for s in v.text if type(v.lit) is not tuple else () if self.changes else (v.lit,):
            got = None if any(kw or a.lit is None for kw, a in args) else _folded(name, s, [a.lit for _, a in args])
            out, missed = _join(out, got), missed or got is None
        missed = missed or v.more or v.holds and type(v.lit) is not tuple or own and not fixed or self.opaque(v)
        if base in _JINJA_TRIMS:
            given = base not in _JINJA_CUTS and any(a.own for _, a in args)  # x.partition('y')[1] is 'y'
            rest = _TEXT if missed or given and (v.open or out is None) else None
            rest = _Value(item=rest, kind="l") if rest and base in _JINJA_SPLITS else rest
            rest = _join(rest, _OUTSIDE if v.open or not own else None)
        else:
            rest = _TEXT if missed or v.open and not marks or not fixed or out is None else _OUTSIDE if v.open else None
        return _join(out, rest) or _TEXT

    # Filters.

    def filtered(self, v: _Value) -> _Value:
        """v|name or v|name(args), the name next."""
        name = self.name()
        while self.take("."):
            name += "." + self.name()
        return self.filter(v, name, self.args() if self.take("(") else [])

    def names(self, name: str, args: list) -> list:
        """The attribute names the arguments of filter name give, each a
        sink."""
        pos, at = [a for kw, a in args if not kw], _JINJA_ATTR_FILTERS.get(name)
        out = [a for kw, a in args if kw in ("attribute", "name")] + ([] if at is None else pos[at:at + 1])
        if any(kw in ("*", "**") for kw, _ in args):
            out.append(_ANY)
        for a in out:
            self.sinks += a.open or type(a.lit) is not str
            self.sink(a, strict=True)
        return out

    def filter(self, v: _Value, name: str, args: list) -> _Value:
        names = self.names(name, args)
        if names and (v.via or v.item is not None and v.item.via):  # attr, map(attribute=), sort(attribute=)
            self.lookedup()
        if name in ("default", "d", "int", "float"):  # the last two give an argument where v is no number
            v = v if name in ("default", "d") else _NUMBER
            for _, a in args:
                v = _join(v, a)
            return v
        if name in _JINJA_NUMERIC:
            return _NUMBER
        if name == "attr":
            out = None
            for s in names[0].text if names else ():
                out = _join(out, self.attr(v, s))
            return out or _ANY
        if name == "map":
            return self.mapped(v, names, args)
        if name == "sum":  # of lists, with start=[]; of none it is start itself
            out = _Value(open=True, item=self.each(self.read_of(self.each(v), names) if names else self.each(v)))
            for a in [a for kw, a in args if not kw][1:] + [a for kw, a in args if kw == "start"]:
                out = _join(_join(out, a), _Value(item=self.each(a)))
            return out
        if name in _JINJA_KEEPS:
            if type(v.lit) is tuple and name in _TUPLE_FOLDS and not v.open and not self.changes:
                return _folded(name, v.lit, []) or _ANY
            out = _Value(open=v.open, item=self.each(v), kind="l", lit=v.lit if name == "list" and type(v.lit) is tuple else None)
            return _join(out, self.made(name, v, args)) if name == "reverse" and (v.text or v.more) else out
        if name in _JINJA_PICKS:
            if type(v.lit) is tuple and name in _TUPLE_FOLDS and not v.open and not self.changes:
                return _folded(name, v.lit, []) or _OUTSIDE
            return self.each(v)
        if name in ("items", "dictsort"):
            return self.pairs(v)
        if name in ("groupby", "batch", "slice"):  # groupby's first argument is an attribute
            fill = [a for kw, a in args if name != "groupby" or kw != "attribute"][name == "groupby" and not args[0][0] if args else 0:]
            return _ANY if v.own or self.opaque(v) or any(a.own for a in fill) else _OUTSIDE
        return self.made(name, v, args)

    def read_of(self, v: _Value, names: list) -> _Value:
        """What attribute=name reads from v, for each of names: "a.0.b" is
        v.a[0].b, and an int an index."""
        out = None
        for a in names:
            out = _join(out, self.item(v, a) if type(a.lit) is int else None)
            for s in a.text:
                got = v
                for part in s.split("."):
                    got = self.item(got, _NUMBER) if part.isdigit() else self.attr(got, part)
                out = _join(out, got)
        return out or _ANY

    def mapped(self, v: _Value, names: list, args: list) -> _Value:
        """v|map(attribute=...), v|map('filter', ...): a list of what each
        gives an item of v."""
        item, out = self.each(v), None
        pos = [a for kw, a in args if not kw]
        if not pos:
            out = self.read_of(item, names)
            for kw, a in args:
                out = _join(out, a if kw == "default" else None)
            return _Value(item=out, kind="l")
        self.sinks += pos[0].open or type(pos[0].lit) is not str
        self.sink(pos[0], strict=True)  # a filter's name: attr reads its next argument
        first = next(k for k, (kw, _) in enumerate(args) if not kw)
        for s in pos[0].text:
            out = _join(out, self.filter(item, s, args[:first] + args[first + 1:]))
        return _Value(item=out or _ANY, kind="l")


def template_escape(text, budget: list | None = None, tokens: "dict | None" = None) -> str:
    """The first Jinja sandbox escape in a chat template (bytes, or text), or
    "": a listed name as written, or built from parts where it is read as an
    attribute name (_Reader); TEMPLATE_UNREAD when the code runs past budget
    (template_budget, shared by the templates of one file), and
    TEMPLATE_UNSURE when it holds no escape but text of the template reaches
    an attribute name the reader does not know, or TEMPLATE_REFUSED in its
    place when Jinja refuses the template (_Reader.refused). tokens maps each special
    token the renderer passes in to the values it may hold
    (template_tokens); None when they are not known, and then each is a text
    the reader does not know. GGUF metadata, tokenizer JSON, .jinja files and
    safetensors metadata share it."""
    if not isinstance(text, str):  # UTF-8, as GGUF strings and .jinja files are: a name may be é
        text = bytes(text).decode("utf-8", "replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")  # as Jinja does first, in strings too
    if esc := TEMPLATE_ESCAPE.search(text):
        return esc.group()
    reader = None
    try:
        reader = _Reader(text, budget or template_budget(), tokens)
        reader.run()
    except TemplateTooLong:
        if not reader or not reader.escape and not reader.unsure:
            return TEMPLATE_UNREAD
    return reader.escape or (("" if not reader.unsure else TEMPLATE_REFUSED if reader.refused() else TEMPLATE_UNSURE))


def gguf_metadata(data) -> "tuple[dict, list, int, str]":
    """The metadata of a GGUF v2 or v3 file, little- or big-endian, as
    llama.cpp and gguf-py read it: each key's value, a string as the
    (start, end) of its bytes, an array of strings as ("strings", offset,
    count), an integer as itself and anything else (a key given twice) as
    None; where the strings lie under each key with chat_template in it, as
    (offset, count) of strings that follow each other (a template, or the
    list of their names); where reading stopped, or -1 when it read every
    key; and the byte order. Reading stops past GGUF_MAX_STRINGS keys,
    strings and arrays, at the first entry that does not parse, and at the
    start of a file of another version."""
    out, templates, size, strings = {}, [], len(data), GGUF_MAX_STRINGS
    if size < 24 or bytes(data[:4]) != b"GGUF":
        return out, templates, -1, "<"
    order = next((o for o in "<>" if struct.unpack_from(o + "I", data, 4)[0] in (2, 3)), "")
    if not order:
        return out, templates, 0, "<"
    endian = "little" if order == "<" else "big"

    def string(pos):
        if pos + 8 > size or (end := pos + 8 + struct.unpack_from(order + "Q", data, pos)[0]) > size:
            raise ValueError("string")
        return pos + 8, end

    def values(pos, t, count, found):
        """Past count values of type t at pos, an array of arrays too; the
        strings in them are added to found."""
        nonlocal strings
        todo = [(t, count)]
        while todo:
            t, count = todo.pop()
            if t in GGUF_SCALARS:
                if (pos := pos + count * GGUF_SCALARS[t][0]) > size:
                    raise ValueError("array")
            elif t == GGUF_STRING:
                if (strings := strings - count) < 0:
                    raise OverflowError
                found.append((pos, count))
                length = struct.Struct(order + "Q").unpack_from
                for _ in range(count):
                    if pos + 8 > size:
                        raise ValueError("string")
                    pos += 8 + length(data, pos)[0]
                if pos > size:
                    raise ValueError("string")
            elif t == GGUF_ARRAY and count:
                if (strings := strings - 1) < 0:
                    raise OverflowError
                if pos + 12 > size:
                    raise ValueError("array")
                todo += [(t, count - 1), struct.unpack_from(order + "IQ", data, pos)]
                pos += 12
            elif t != GGUF_ARRAY:
                raise ValueError("type")
        return pos

    pos = entry = 24
    try:
        for _ in range(struct.unpack_from(order + "Q", data, 16)[0]):
            entry = pos
            if (strings := strings - 1) < 0:
                raise OverflowError
            ks, pos = string(pos)
            key, found = bytes(data[ks:pos]).decode("utf-8", "surrogateescape"), []
            if pos + 4 > size:
                raise ValueError("type")
            t, pos = struct.unpack_from(order + "I", data, pos)[0], pos + 4
            if t == GGUF_STRING:
                found.append((pos, 1))
                v = string(pos)
                pos = v[1]
            elif t in GGUF_SCALARS:
                n, signed = GGUF_SCALARS[t]
                if pos + n > size:
                    raise ValueError("scalar")
                v = int.from_bytes(data[pos:pos + n], endian, signed=signed) if signed is not None else None
                pos += n
            elif t == GGUF_ARRAY and pos + 12 <= size:
                et, count = struct.unpack_from(order + "IQ", data, pos)
                v = ("strings", pos + 12, count) if et == GGUF_STRING else None
                pos = values(pos + 12, et, count, found)
            else:
                raise ValueError("type")
            out[key] = None if key in out else v
            templates += found if "chat_template" in key else ()
            if len(templates) > MAX_TEMPLATE_TOKENS:
                raise OverflowError
    except (ValueError, OverflowError):
        return out, templates, entry, order
    return out, templates, -1, order


def gguf_templates(data, templates: list, unread: int, order: str, budget: list):
    """The templates of a GGUF file, each alone, for first_escape: the strings
    gguf_metadata lists, and where it stopped reading (unread) the text that
    follows each "chat_template", TEMPLATE_WINDOW bytes of it, as one where
    these overlap."""
    for pos, count in templates:
        for _ in range(count):
            spend(budget, 1)
            n = struct.unpack_from(order + "Q", data, pos)[0]
            yield data[pos + 8:pos + 8 + min(n, MAX_TEMPLATE)], TEMPLATE_TOO_LONG if n > MAX_TEMPLATE else ""
            pos += 8 + n
    m = CHAT_TEMPLATE.search(data, unread) if unread >= 0 else None
    while m:
        start, end = m.end(), m.end() + TEMPLATE_WINDOW
        while (m := CHAT_TEMPLATE.search(data, m.end(), end)) and end - start < MAX_TEMPLATE:
            end = m.end() + TEMPLATE_WINDOW
        yield data[start:end], TEMPLATE_AFTER_STRINGS
        m = m or CHAT_TEMPLATE.search(data, end)


def gguf_tokens(data, meta: dict, order: str = "<") -> "dict | None":
    """The special tokens of a GGUF file, for template_tokens: name -> the
    string of its *_token_id in the token list, or None (not known) when
    the file gives no such id in the list, as llama.cpp then takes a default
    id of its own; None without a token list."""
    arr = meta.get("tokenizer.ggml.tokens")
    if type(arr) is not tuple or len(arr) != 3:
        return None
    want, out = {}, {}
    for name, keys in GGUF_TOKEN_IDS.items():
        ids = [i for k in keys if type(i := meta.get(f"tokenizer.ggml.{k}_token_id")) is int and 0 <= i < arr[2]]
        for i in ids:
            want.setdefault(i, []).append(name)
        if not ids:
            out[name] = [None]
    pos = arr[1]
    for i in range(max(want, default=-1) + 1):
        n = struct.unpack_from(order + "Q", data, pos)[0]
        for name in want.get(i, ()):
            out.setdefault(name, []).append(bytes(data[pos + 8:pos + 8 + n]).decode("utf-8", "replace"))
        pos += 8 + n
    return out


def declared_tokens(doc) -> dict:
    """The special tokens a tokenizer_config.json or special_tokens_map.json
    declares, for template_tokens: name -> the values it may hold, each
    token a string or {"content": ...}. The list additional_special_tokens
    is a tuple, and so is extra_special_tokens when it is a list (it is
    both names); as a dict it names more tokens, and so does
    model_specific_special_tokens. transformers passes all of them to the
    template, and any other key that ends in _token too."""
    out = {}
    if not isinstance(doc, dict):
        return out

    def text(v):
        v = v.get("content") if isinstance(v, dict) else v
        return v if isinstance(v, str) else None

    for name, v in doc.items():
        if isinstance(name, str) and name.endswith("_token") and (t := text(v)) is not None:
            out[name] = [t]
    for key in ("additional_special_tokens", "extra_special_tokens"):
        if isinstance(v := doc.get(key), list):
            v = tuple(t for t in map(text, v) if t is not None)
            for name in {key, "additional_special_tokens"}:
                out.setdefault(name, []).append(v)
    for key in ("extra_special_tokens", "model_specific_special_tokens"):
        if isinstance(extra := doc.get(key), dict):
            for k, v in extra.items():
                if isinstance(k, str) and (t := text(v)) is not None:
                    out.setdefault(k, []).append(t)
    return out


def template_tokens(sources) -> dict:
    """The values each special token may hold over sources, for
    template_escape: each source a dict from declared_tokens or gguf_tokens,
    or None when one is not known, which puts every name of SPECIAL_TOKENS
    and ANY_TOKEN at an unknown value (None). A name of SPECIAL_TOKENS but
    the list that no source sets is unknown too, as the loader may take it
    from elsewhere (a SentencePiece model's bos_piece); any other name no
    source sets is not passed in."""
    out = {}
    for src in sources:
        for name, v in (_UNKNOWN_TOKENS if src is None else src).items():
            vals = out.setdefault(name, [])
            vals += [x for x in v if x not in vals]
    for name in SPECIAL_TOKENS[:-1]:
        out.setdefault(name, [None])
    return out


def sibling_tokens(path: str, skip: str = "") -> list:
    """The token sources of the tokenizer files beside path, as transformers
    loads them (special_tokens_map.json overrides tokenizer_config.json in
    older configs, so both are sources): declared_tokens of each that is
    there, None for one that cannot be read or for GGUF weights beside it,
    and [None] when there is none. skip is a file already read."""
    d = os.path.dirname(path)
    if os.path.basename(d) == "additional_chat_templates":
        d = os.path.dirname(d)
    try:
        names = os.listdir(d or ".")
    except OSError:
        return [None]
    out = [None] if any(n.lower().endswith(".gguf") for n in names) else []
    found = False
    for fn in ("tokenizer_config.json", "special_tokens_map.json"):
        p = os.path.join(d, fn)
        try:
            st = os.stat(p)
        except OSError:
            continue
        found = True
        if skip and os.path.basename(skip).lower() == fn:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_TEMPLATE:
            out.append(None)
            continue
        try:
            with open(p, "rb") as f:
                out.append(declared_tokens(json.loads(f.read())))
        except (OSError, ValueError, RecursionError):
            out.append(None)
    return out if found or out else [None]


def large_json_templates(data, budget: list):
    r"""The templates in JSON text too large to decode whole, for
    first_escape: each string in the value of each "chat_template" key (its
    characters as written or as \u escapes), decoded as the loader decodes it
    (\" \\ \u005f). A value is read to its end or for MAX_TEMPLATE bytes, and
    what lies in it is not read again as a key."""
    m = (find := CHAT_TEMPLATE_JSON if data.find(b"\\u00") >= 0 else CHAT_TEMPLATE).search(data)
    while m:
        pos, key = m.end(), _JSON_KEY.match(data, m.end())
        before = bytes(data[max(m.start() - 2, 0):m.start()])
        if key and before[-1:] == b'"' and before != b'\\"':
            pos, end, depth = key.end(), min(len(data), m.start() + MAX_TEMPLATE), 0
            while part := _JSON_MARK.search(data, pos, end) if depth else _JSON_MARK.match(data, pos, end):
                spend(budget, 1)
                pos = part.end()
                if part.group() == b'"':
                    if not (text := _JSON_STRING.match(data, part.start(), end)):
                        yield bytes(data[pos:end]).decode("unicode-escape", "replace"), TEMPLATE_TOO_LONG
                        depth, pos = 0, end
                        break
                    yield _json_string(text.group()), ""
                    pos = text.end()
                else:
                    depth += 1 if part.group() in b"[{" else -1
                if depth <= 0:
                    break
            if depth > 0:  # not closed
                yield "", TEMPLATE_TOO_LONG
                pos = end
        m = find.search(data, pos)


def _json_string(text: bytes) -> str:
    try:
        return json.loads(text, strict=False)
    except ValueError:
        return text.decode("unicode-escape", "replace")


def first_escape(templates, budget: list, tokens: "dict | None" = None) -> str:
    """The first escape in templates, each read alone (template_escape) and
    given with why it is not read whole, or ""; where none holds one, why a
    template was not read, or ""."""
    unread = ""
    try:
        for text, why in templates:
            esc = template_escape(text, budget, tokens)
            if esc and esc not in TEMPLATE_NOT_READ:
                return esc
            unread = min((u for u in (unread, why, esc) if u), key=template_rank, default="")
    except TemplateTooLong:
        unread = min((u for u in (unread, TEMPLATE_UNREAD) if u), key=template_rank)
    return unread


def json_doc(data):
    """The JSON document data holds, or None."""
    try:
        return json.loads(bytes(data))
    except (ValueError, RecursionError):
        return None


def json_chat_templates(doc) -> list[tuple[str, str]]:
    r"""The (name, template) pairs of a JSON object's chat_template field, as
    transformers reads tokenizer_config.json and chat_template.json: one
    string, a list of {"name", "template"}, or a dict of name -> template,
    which transformers keeps as it is and renders by name. Decoded
    (json_doc), so escapes in the JSON text (\u005f) are read as the loader
    reads them."""
    tpl = doc.get("chat_template") if isinstance(doc, dict) else None
    if isinstance(tpl, str):
        return [("", tpl)]
    if isinstance(tpl, dict):
        return [(str(n), t) for n, t in tpl.items() if isinstance(t, str)]
    out = []
    for t in tpl if isinstance(tpl, list) else []:
        if isinstance(t, dict) and isinstance(t.get("template"), str):
            out.append((str(t.get("name", "")), t["template"]))
    return out


HDF5_SIGNATURE = b"\x89HDF\r\n\x1a\n"


def utf8(data, encoding: str) -> bytearray:
    """Text data as UTF-8, a part at a time, as it can be large."""
    decoder, out, step = codecs.getincrementaldecoder(encoding)("replace"), bytearray(), 1 << 20
    for i in range(0, len(data), step):
        out += decoder.decode(bytes(data[i:i + step]), i + step >= len(data)).encode("utf-8", "replace")
    return out


def is_hdf5(size: int, at) -> bool:
    """Whether size bytes are an HDF5 file: its signature is at the start, or
    at 512, 1024, 2048, ... behind a block that the library skips. at(n)
    gives the bytes from n on."""
    n = 0
    while n + 8 <= size:
        if bytes(at(n)[:8]) == HDF5_SIGNATURE:
            return True
        n = n * 2 or 512
    return False


def structural(location: str, name: str, data, member: str = "") -> list[dict]:
    """Checks on non-pickle model formats; data is bytes or an mmap."""
    out = []
    where = f" (in {member})" if member else ""
    head = bytes(data[:8])
    low = name.lower()
    if low.endswith(".json") and (encoding := json.detect_encoding(head)) not in ("utf-8", "utf-8-sig"):
        if len(data) > MAX_BYTES:
            return [not_scanned(location, f"{encoding} text larger than the {MAX_BYTES}-byte limit", member)]
        data = utf8(data, encoding)

    def add(sev: str, msg: str, evidence: str = ""):
        f = {"detection_id": "CG-SC-001", "severity": sev, "location": location, "message": msg + where}
        if evidence:
            f["evidence"] = evidence[:120]
        if member:
            f["attributes"] = {"member": member}
        out.append(f)

    # Each check stands alone: what makes a file look like one format says
    # nothing about the loader that its name picks. Keras keeps a SavedModel's
    # layers as JSON in keras_metadata.pb, and before TensorFlow 2.5 in
    # saved_model.pb.
    if (low.endswith(TF_GRAPH_EXTENSIONS) or low.endswith(".json") and names_class(data) or
            is_hdf5(len(data), lambda n: data[n:n + 8])) and lambda_layer(data):
        add("critical", "Keras model contains a Lambda layer: arbitrary code execution when loaded", "Lambda")
    if head[:4] == b"GGUF":
        (meta, templates, unread, order), budget = gguf_metadata(data), template_budget()
        if esc := first_escape(gguf_templates(data, templates, unread, order, budget), budget,
                               template_tokens([gguf_tokens(data, meta, order)])):
            add(*((template_severity(esc), "GGUF chat template " + esc, "") if esc in TEMPLATE_NOT_READ else
                  ("critical", "GGUF chat template " + TEMPLATE_ESCAPED, esc)))
    if low.endswith(".onnx"):
        for m in ONNX_LOCATION.finditer(data):
            n = m.group(1)[0]
            val = bytes(data[m.end(): m.end() + n]).decode("utf-8", "replace")
            norm = val.replace("\\", "/")
            if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm) or ".." in norm.split("/"):
                add("high", "ONNX external data points outside the model directory (arbitrary file read)", val)
                break
    if low.endswith(TF_GRAPH_EXTENSIONS):
        # The operation's name is searched as text, anywhere in the file: a
        # protobuf length can be written in more than one way, so a match on
        # the field's bytes would miss a graph the loader reads the same.
        if data.find(b"WriteFile") >= 0:
            add("high", "TensorFlow graph holds a WriteFile operation: running the model writes a file "
                        "the publisher chose", "WriteFile")
        elif data.find(b"ImmutableConst") >= 0:
            # Only the converter for memory-mapped mobile models writes this
            # operation, and its output is a package, not a plain graph.
            add("high", "TensorFlow graph holds an ImmutableConst operation: running the model maps a file "
                        "the publisher chose into memory", "ImmutableConst")
        elif data.find(b"ReadFile") >= 0:
            add("medium", "TensorFlow graph holds a ReadFile operation: running the model reads a file "
                          "the publisher chose", "ReadFile")
    # A tokenizer config's chat_template is rendered like GGUF metadata. Up to
    # MAX_TEMPLATE the JSON is decoded when it holds the key or any \u
    # escape (the key may be escaped); past it the key is searched for.
    if low.endswith(".json"):
        if len(data) > MAX_TEMPLATE:
            budget = template_budget()
            found = [("", first_escape(large_json_templates(data, budget), budget))]
        elif CHAT_TEMPLATE.search(data) or data.find(b"\\u") >= 0:
            budget, doc = template_budget(), json_doc(data)
            found = json_chat_templates(doc)
            if found:
                beside = [None] if member else sibling_tokens(location, location)
                tokens = template_tokens([declared_tokens(doc)] + beside)
                found = [(f'"{n[:64]}" ' if n else "", template_escape(t, budget, tokens)) for n, t in found]
        else:
            found = []
        # An escape in any template is reported before a template not read.
        for tname, esc in sorted((f for f in found if f[1]), key=lambda f: template_rank(f[1]))[:1]:
            add(*((template_severity(esc), f"tokenizer chat template {tname}{esc}", "") if esc in TEMPLATE_NOT_READ else
                  ("critical", f"tokenizer chat template {tname}{TEMPLATE_ESCAPED}", esc)))
    if chat_template_file(name, member):
        if len(data) > MAX_TEMPLATE:
            return out + [not_scanned(location, f"chat template larger than the {MAX_TEMPLATE}-byte limit", member)]
        esc = template_escape(data, tokens=template_tokens([None] if member else sibling_tokens(location)))
        if esc == TEMPLATE_UNREAD:
            out.append(not_scanned(location, "chat template " + TEMPLATE_UNREAD, member))
        elif esc:
            add(*((template_severity(esc), "chat template file " + esc, "") if esc in TEMPLATE_NOT_READ else
                  ("critical", "chat template file " + TEMPLATE_ESCAPED, esc)))
    return out


_TENSOR = re.compile(r"(.+)/[0-9]+\Z")


def raw_tensors(names: list[str]) -> set[str]:
    """The members of a PyTorch archive that hold the bytes of one tensor:
    data/0, data/1, ... beside data.pkl (constants/0 beside constants.pkl in a
    TorchScript archive). torch copies them and unpickles none."""
    held = set(names)
    return {n for n in held if (m := _TENSOR.match(n)) and m.group(1) + ".pkl" in held}


# Numbers, text, raw bytes and times, as numpy writes them in a header.
_PLAIN_DTYPE = re.compile(r"[<>|=]?[biufcSUV]\d+\Z|[<>|=]?[mM]8(\[\d*[a-z]+\])?\Z")


def _plain_dtype(d) -> bool:
    """Whether the dtype d of a .npy header is one without Python objects: a
    word, a pair of one and a shape, or a list of fields (name, dtype) or
    (name, dtype, shape). numpy reads other forms too, so any other is not."""
    def is_shape(s):
        return type(s) is int or type(s) is tuple and all(type(n) is int for n in s)

    if type(d) is str:
        return _PLAIN_DTYPE.match(d) is not None
    if type(d) is tuple:
        return len(d) == 2 and _plain_dtype(d[0]) and is_shape(d[1])
    return type(d) is list and all(
        type(f) is tuple and len(f) in (2, 3) and _plain_dtype(f[1]) and is_shape(f[2] if len(f) == 3 else 0) for f in d)


def holds_objects(header: bytes) -> bool:
    """Whether the header of a .npy file can name a dtype with Python objects,
    for which numpy unpickles the rest. One that cannot be read can."""
    try:
        return not _plain_dtype(ast.literal_eval(header.decode("latin-1").strip())["descr"])
    except Exception:
        return True


def scan_bytes(location: str, name: str, data: bytes, legacy_ok: bool, depth: int = 0, member: str = "",
               raw: bool = False, torchscript: bool = False) -> list[dict]:
    """Scan one blob: a file, an archive member or a decompressed stream. raw
    says that its reader copies it and does not unpickle it, so that only an
    import by known names is worth a report. torchscript says that it is the
    data.pkl, constants.pkl or traced_inputs.pkl of a TorchScript archive (torchscript_pickles),
    read as it is and not decompressed or unwrapped."""
    if not data:
        return []
    head = data[:8]
    out = []
    if depth:  # A member or a decompressed stream; a file on disk is checked by scan_file
        out += each_check(location, (
            lambda: safetensors_findings(location, io.BytesIO(data), len(data), data[:HEAD_BYTES], member, name),
            lambda: structural(location, name, data, member)), member)
    kind = unread_archive(head) or legacy_ok and not raw and unread_stream(head)
    if kind:
        return out + [not_scanned(location, f"{kind} archive format is not read", member)]
    is_zip = head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (name.lower().endswith((".zip", ".pt", ".pth", ".keras", ".npz", ".ckpt"))
                                                            and zipfile.is_zipfile(io.BytesIO(data)))
    is_tar = len(data) > 262 and data[257:262] == b"ustar"
    if depth < MAX_DEPTH:
        if is_zip:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    return out + scan_zip(location, name, z, depth, member)
            except Exception as exc:
                out.append(not_scanned(location, f"zip archive could not be opened ({type(exc).__name__})", member))
        if is_tar:
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    return out + scan_tar(location, name, t, depth, member)
            except Exception as exc:
                out.append(not_scanned(location, f"tar archive could not be opened ({type(exc).__name__})", member))
        inner, cut = unwrap(data)
        if inner is not None:
            if cut:
                out.append(not_scanned(location, f"stream decompresses to more than {MAX_DECOMPRESSED} bytes; "
                                                 "only the start was scanned", member))
            bare = uncompressed_name(name)  # model.safetensors.gz holds model.safetensors
            if bare == name.lower():
                bare = name.rsplit(".", 1)[0] if model_ext(name) and not core_ext(name) else name
            return out + scan_bytes(location, bare, inner, legacy_ok or model_ext(name), depth + 1, member)
    elif is_zip or is_tar or unwrap(data)[0] is not None:
        out.append(not_scanned(location, f"archive or compressed stream nested more than {MAX_DEPTH} levels deep", member))
    if head[:6] == b"\x93NUMPY" and len(data) > 12:
        major = data[6]
        hlen = int.from_bytes(data[8:10], "little") if major == 1 else int.from_bytes(data[8:12], "little")
        body = data[(10 if major == 1 else 12) + hlen:]
        if looks_like_pickle(body[:2], True):
            plain = not holds_objects(data[10 if major == 1 else 12:][:hlen])
            return out + findings_for(location, body, strict=not plain, member=member, named_only=plain, depth=depth)
        return out
    if looks_like_pickle(head, legacy_ok):
        return out + findings_for(location, data, strict=core_ext(name), member=member, named_only=raw, depth=depth,
                                  torchscript=torchscript)
    if legacy_ok and head[:1] in START_OPS:  # a legacy pickle can start with any of them
        out += findings_for(location, data, strict=False, member=member, named_only=True, depth=depth)
    return out


HEAD_BYTES = 512  # read from a member too large to scan, to tell code from raw data


def could_hold_code(name: str, head: bytes) -> bool:
    """Whether an archive member too large to read could hold code. Raw
    tensor storage (PyTorch's archive/data/N) holds none and is skipped, or
    every large checkpoint would fail the gate. A pickle header, a pickle
    extension, a nested archive or compressed stream, or a NumPy array of
    objects is reported as not scanned."""
    if core_ext(name) or looks_like_pickle(head[:2], False):
        return True
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or head[257:262] == b"ustar" or compressed_magic(head):
        return True
    if head[:6] == b"\x93NUMPY":
        return b"'O'" in head or b"|O" in head or b"object" in head
    return False


MAX_SOURCE = 256 << 10  # bytes of one source member that is parsed: the largest of a real archive measured is 193 KB; a larger one is walked as a pickle
MAX_PARSE = 4 << 20     # bytes of source parsed in one archive, all members (a real one holds 1.1 MB): ast.parse of 128 KiB takes 0.15 s and 120 MB, and one member at a time is in memory


def torchscript_sources(names: list[str]) -> set[str]:
    """The members of a TorchScript archive (torch.jit.save) that are its source: `D/code/**/*.py`, in a directory D
    that also holds `constants.pkl` and `data.pkl`. Names are the central directory's, as torch reads them, and are
    matched in their exact case (torch's lookup folds ASCII case, so this takes less than torch does: a name in
    another case is walked as a pickle). An empty or `.` or `..` part, a backslash or a leading slash makes a name
    no source."""
    parts = {n: n.split("/") for n in names}
    roots = {p[0] for p in parts.values() if len(p) == 2 and p[1] == "data.pkl"}
    roots &= {p[0] for p in parts.values() if len(p) == 2 and p[1] == "constants.pkl"}
    return {n for n, p in parts.items() if len(p) >= 3 and p[0] in roots and p[1] == "code" and p[-1].endswith(".py")
            and n.isascii() and "\\" not in n and not any(c in ("", ".", "..") for c in p)}


def torchscript_pickles(names: list[str], sources: set[str]) -> set[str]:
    """The `D/data.pkl`, `D/constants.pkl` and `D/traced_inputs.pkl` of the directories D of a TorchScript archive (those
    that hold a source member, `sources` of torchscript_sources): the three that torch.jit.load reads with its own
    unpickler (import.cpp lines 315 and 324, torch 2.16.0; torch.jit.save of a traced module writes the last, the inputs
    it was traced with, and torch.jit.load reads it when asked to restore shapes). A name that the archive holds twice is
    left out: which of the two torch reads is not known here. names are all of the archive's, split or not."""
    count: dict[str, int] = {}
    for n in names:
        count[n] = count.get(n, 0) + 1
    roots = {n.split("/")[0] for n in sources}
    return {f"{r}/{f}" for r in roots for f in ("data.pkl", "constants.pkl", "traced_inputs.pkl") if count.get(f"{r}/{f}") == 1}


MAX_TYPE = 512        # characters of a type text: the longest of real archives measured is under 100
MAX_TYPE_DEPTH = 8    # List[List[...]] levels; torch writes the type of a container of a module's attribute
_TYPE_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TYPE_CLASS = re.compile(r"__torch__(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_TYPE_BASE = frozenset({"int", "float", "bool", "str", "Tensor", "Any", "NoneType", "complex", "Device", "number"})


def torchscript_type(text: str) -> bool:
    """Whether text is a type as torch.jit.save prints one for a list or a dict (Type::annotation_str, torch 2.16.0
    aten/src/ATen/core/type.cpp and jit_type.h), in a grammar that is strict on purpose: no space but the one after a
    comma, ASCII only, at most MAX_TYPE characters and MAX_TYPE_DEPTH levels.

        tagged    = ("List[" type "]") | ("Dict[" type ", " type "]")      the two that torch accepts for a tag
        type      = base | "List[" type "]" | "Dict[" type ", " type "]" | "Optional[" type "]"
                  | "Tuple[" type {", " type} "]" | "Tuple[()]" | class
        base      = int float bool str Tensor Any NoneType complex Device number
        class     = "__torch__" {"." identifier}                           a class of the archive's own source

    Union, Future, RRef, Callable, a lowercase `list[int]` and the other types of TorchScript are not in it: a text
    outside the grammar is reported."""
    if not (isinstance(text, str) and text.startswith(("List[", "Dict[")) and len(text) <= MAX_TYPE):
        return False

    def one(i: int, depth: int) -> int:
        """The end of the type that starts at i, or -1."""
        for head, arity in (("List[", 1), ("Optional[", 1), ("Dict[", 2)):
            if text.startswith(head, i):
                if depth > MAX_TYPE_DEPTH:
                    return -1
                i += len(head)
                for k in range(arity):
                    if k:
                        if not text.startswith(", ", i):
                            return -1
                        i += 2
                    if (i := one(i, depth + 1)) < 0:
                        return -1
                return i + 1 if text.startswith("]", i) else -1
        if text.startswith("Tuple[", i):
            if text.startswith("Tuple[()]", i):
                return i + 9
            if depth > MAX_TYPE_DEPTH:
                return -1
            i += 6
            while (i := one(i, depth + 1)) >= 0:
                if text.startswith("]", i):
                    return i + 1
                if not text.startswith(", ", i):
                    return -1
                i += 2
            return -1
        m = _TYPE_CLASS.match(text, i) if text.startswith("__torch__.", i) else _TYPE_WORD.match(text, i)
        return m.end() if m and (m.group() in _TYPE_BASE or m.group().startswith("__torch__.")) else -1

    return one(0, 1) == len(text)


def python_source(data: bytes, left: "list | None" = None) -> bool:
    """Whether the bytes are Python source: UTF-8 that Python's parser accepts. Nothing is run. A pickle that calls
    anything has an opcode, a name and its arguments in a form that is not Python (text after a GLOBAL on lines of its
    own, a protocol mark, a null byte), and one that is not read as source stays a pickle here. A member over
    MAX_SOURCE, or one that left (the bytes still to parse in this archive, [MAX_PARSE] at its start) cannot cover, is
    not parsed and is not source: the parser costs memory and time that grow with the text, and the member is walked
    as before."""
    if len(data) > MAX_SOURCE or left is not None and len(data) > left[0]:
        return False
    if left is not None:
        left[0] -= len(data)
    try:
        ast.parse(data.decode("utf-8"))
    except Exception:  # noqa: BLE001 - a syntax error, a null byte, a nesting too deep, no memory: not source
        return False
    return True


def member_name(info: zipfile.ZipInfo) -> "tuple[str, bool]":
    """The name PyTorch's reader gives a zip member, and whether Python's zipfile reads another. The reader takes the
    bytes of the central directory's name; zipfile decodes them as UTF-8 where flag bit 11 is set, as cp437 where not, and
    shows the name of a 0x7075 Unicode Path field instead where there is one. The two readers disagree only where
    the bytes of the name seen by zipfile are not those bytes: an Info-ZIP archive of a UTF-8 locale holds the UTF-8
    bytes with bit 11 clear and a 0x7075 field of the same name, and zipfile's own name is then the one torch reads
    (a name cut at a NUL, or a name in a local charset with a UTF-8 field, is a disagreement)."""
    raw = info.orig_filename
    # zipfile writes os.sep as "/" in the name it shows, on Windows: the same bytes by another spelling (an old .NET
    # ZipFile.CreateFromDirectory wrote backslashes), not a disagreement
    shown = raw.replace(os.sep, "/") if os.sep != "/" else raw
    if shown == info.filename:
        return raw, False
    try:
        same = shown.encode("utf-8" if info.flag_bits & 0x800 else "cp437") == info.filename.encode("utf-8")
    except UnicodeError:
        same = False
    return (info.filename, False) if same else (raw, True)


def scan_zip(location: str, name: str, z: zipfile.ZipFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    infos = z.infolist()
    if len(infos) > MAX_MEMBERS:
        out.append(not_scanned(location, f"archive has {len(infos)} members; only the first {MAX_MEMBERS} were scanned", member))
    slip = next((n for i in infos[:MAX_MEMBERS] for n in (i.orig_filename, i.filename) if leaves_directory(n)), None)
    if slip is not None:
        out.append(traversal(location, slip, member))
    # A name is the one in the central directory: PyTorch reads that, and a 0x7075 field gives Python another. A
    # member with two names is walked as a pickle under the first, whatever either says of it (a directory, a
    # source, a tensor), and is reported.
    named = [(i, *member_name(i)) for i in infos[:MAX_MEMBERS]]
    tensors = raw_tensors([member_name(i)[0] for i in infos if not member_name(i)[1]])
    sources, parse = torchscript_sources([r for _, r, split in named if not split]), [MAX_PARSE]
    typed = torchscript_pickles([r for _, r, _ in named], sources)
    debug = set()  # the pickles that torch writes beside the source it was compiled from, for error messages
    for info, raw, split in named:
        if split:
            out.append(two_names(location, raw, info.filename, member))
        elif raw.endswith("/"):
            continue
        inner = f"{member}/{raw}" if member else raw
        if info.flag_bits & 0x1:
            out.append(not_scanned(location, "archive member is encrypted", inner))
            continue
        if info.file_size > MAX_DECOMPRESSED:
            try:
                with z.open(info) as f:
                    head = f.read(HEAD_BYTES)
                    out += safetensors_findings(location, f, info.file_size, head, inner, raw)
            except Exception:
                head = b"\x80\x05"  # unreadable: assume the worst
            if could_hold_code(raw, head):
                out.append(not_scanned(location, f"archive member larger than {MAX_DECOMPRESSED} bytes", inner))
            continue
        try:
            data = z.read(info)
        except Exception as exc:  # CRC mismatch, bad compression, unsupported method
            out.append(not_scanned(location, f"archive member could not be read ({type(exc).__name__})", inner))
            continue
        if raw in sources and python_source(data, parse):
            debug.add(f"{inner}.debug_pkl")
            continue  # torch.jit.load compiles it and unpickles none of it
        out += each_check(location, [lambda: scan_bytes(
            location, raw, data, legacy or model_ext(raw), depth + 1, inner, raw=raw in tensors,
            torchscript=raw in typed and not split)], inner)
    return out + shipped_in_archive(location, [r for _, r, split in named if split or not r.endswith("/")], member, out, debug)


def scan_tar(location: str, name: str, t: tarfile.TarFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    slipped = False
    names = []
    try:
        for i, info in enumerate(t):
            if i >= MAX_MEMBERS:
                out.append(not_scanned(location, f"archive has more than {MAX_MEMBERS} members; the rest were not scanned",
                                       member))
                break
            # A link is checked by its target too: a link that points out of
            # the directory lets a later member write through it.
            link = info.linkname if info.issym() or info.islnk() else ""
            if not slipped and (leaves_directory(info.name) or (link and leaves_directory(link))):
                out.append(traversal(location, info.name if leaves_directory(info.name) else link, member))
                slipped = True
            if not info.isdir():
                names.append(info.name)
            if not info.isfile():
                continue
            inner = f"{member}/{info.name}" if member else info.name
            if info.size > MAX_DECOMPRESSED:
                f = t.extractfile(info)
                head = f.read(HEAD_BYTES) if f is not None else b""
                if f is not None:
                    out += safetensors_findings(location, f, info.size, head, inner, info.name)
                if f is None or could_hold_code(info.name, head):
                    out.append(not_scanned(location, f"archive member larger than {MAX_DECOMPRESSED} bytes", inner))
                continue
            f = t.extractfile(info)  # reads bytes only; nothing is written to disk
            if f is None:
                continue
            data = f.read()
            out += each_check(location, [lambda: scan_bytes(
                location, info.name, data, legacy or model_ext(info.name), depth + 1, inner)], inner)
    except Exception as exc:  # truncated or corrupt: the rest of the archive is unread
        out.append(not_scanned(location, f"tar archive could not be read to the end ({type(exc).__name__})", member))
    return out + shipped_in_archive(location, names, member, out)


def safetensors_problem(header: bytes, buffer: int) -> tuple[str, str]:
    """What is wrong with a safetensors header, as (severity, reason): high
    with the reason the reference loader refuses it, medium with why its
    __metadata__ is unusual for weights, or ("", ""). buffer is the byte count
    after the header: every byte of it must be in exactly one tensor, so
    nothing else (a pickle, an archive) can ride along."""
    try:
        doc = json.loads(header.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "high", "the header is not UTF-8 JSON"
    if not isinstance(doc, dict) or not header.startswith(b"{"):
        return "high", "the header is not a JSON object"
    meta = doc.pop("__metadata__", {})
    if not isinstance(meta, dict) or not all(isinstance(v, str) for v in meta.values()):
        return "high", "__metadata__ is not a map of strings"
    spans = []
    for name, t in doc.items():
        t = t if isinstance(t, dict) else {}
        shape, offsets, bits = t.get("shape"), t.get("data_offsets"), SAFETENSORS_DTYPES.get(t.get("dtype"))
        if not bits or not sizes(shape) or not sizes(offsets) or len(offsets) != 2 or offsets[0] > offsets[1]:
            return "high", f"tensor {name[:64]!r} is not a dtype, shape and data_offsets entry"
        size = bits
        for d in shape:
            size *= d
        if size % 8 or size // 8 != offsets[1] - offsets[0]:
            return "high", f"tensor {name[:64]!r}: dtype and shape do not match its byte range"
        spans.append(offsets)
    end = 0
    for begin, stop in sorted(spans):
        if begin != end:
            return "high", ("tensors overlap" if begin < end else "bytes between tensors belong to none")
        end = stop
    if end > buffer == 0:
        return "medium", SAFETENSORS_CUT
    if end != buffer:
        return "high", ("bytes after the last tensor belong to none" if end < buffer else "a tensor ends past the file")
    budget = template_budget()
    for key, v in meta.items():
        if looks_like_pickle(v[:2].encode("latin-1", "replace"), False) or looks_like_pickle(b64_head(v), False):
            return "medium", f"__metadata__ {key[:64]!r} holds a pickle"
        if esc := template_escape(v, budget):
            return "medium", f"__metadata__ {key[:64]!r} " + (
                "holds template code longer than the read limit" if esc == TEMPLATE_UNREAD else
                "holds template code that builds a name the reader does not compute" if esc == TEMPLATE_UNSURE else
                "holds template code that is not valid Jinja" if esc == TEMPLATE_REFUSED else
                "holds a Jinja sandbox escape")
    return "", ""


def sizes(v) -> bool:
    """Whether v is a JSON list of non-negative integers (true and false are not)."""
    return isinstance(v, list) and all(type(x) is int and x >= 0 for x in v)


def b64_head(v: str) -> bytes:
    """The first bytes of v read as base64 (standard or URL-safe), or b""."""
    try:
        return base64.b64decode(v[:8].translate(B64_URLSAFE), validate=True)
    except ValueError:
        return b""


def safetensors_findings(path: str, f, size: int, head: bytes, member: str = "", name: str = "") -> list[dict]:
    """B265: a .safetensors file, or any file whose head reads as a
    safetensors header (a length, then a JSON object with tensor keys), is
    checked as the loader would check it. Only the header is read. B377: f
    may be an archive member or a decompressed stream, named name, at
    member in the file at path."""
    n = int.from_bytes(head[:8], "little") if len(head) >= 8 else -1
    if not (name or path).lower().endswith(".safetensors") and not (
            2 <= n <= SAFETENSORS_MAX_HEADER and head[8:9] == b"{" and SAFETENSORS_KEYS.search(head, 8)):
        return []
    if n < 0 or n > SAFETENSORS_MAX_HEADER or 8 + n > size:
        severity, reason = "high", f"the header length ({max(n, 0)} bytes) is out of range"
    else:
        f.seek(8)
        severity, reason = safetensors_problem(f.read(n), size - 8 - n)
    if not severity:
        return []
    rec = {"detection_id": "CG-SC-001", "severity": severity, "location": path, "evidence": reason[:120],
           "message": ("safetensors file has no tensors after its header: the loader refuses it"
                       if reason == SAFETENSORS_CUT else SAFETENSORS_MESSAGES[severity]) + (f" (in {member})" if member else "")}
    if member:
        rec["attributes"] = {"member": member}
    return [rec]


def chat_template_file(path: str, member: str = "") -> bool:
    """Whether a .jinja file is a chat template: transformers writes
    chat_template.jinja and additional_chat_templates/*.jinja, and a .jinja
    next to tokenizer files or weights is one too, but for a member of an
    archive, beside which nothing is looked up."""
    low = path.lower()
    if not low.endswith(".jinja"):
        return False
    d = os.path.dirname(path)
    if os.path.basename(low) == "chat_template.jinja" or os.path.basename(d) == "additional_chat_templates":
        return True
    if member:
        return False
    try:
        names = os.listdir(d or ".")
    except OSError:
        return False
    return any(x.lower() in MODEL_DIR_FILES or x.lower().endswith(MODEL_DIR_EXTENSIONS) for x in names)


def scan_file(path: str) -> list[dict]:
    try:
        st = os.lstat(path)
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
        return []
    low, legacy_ok = path.lower(), model_ext(path)

    def scan_open() -> list[dict]:
        with open(path, "rb") as f:
            head = f.read(512)
            # Whatever else its first bytes look like: a loader that skips
            # what it does not know reads the file all the same.
            structured = head[:4] == b"GGUF" or low.endswith((".onnx", ".json") + TF_GRAPH_EXTENSIONS) or \
                chat_template_file(path) or is_hdf5(st.st_size, lambda n: (f.seek(n), f.read(8))[1])

            def structure() -> list[dict]:
                # Any size: a Keras config padded past a cap would otherwise
                # be skipped. Large JSON without "class_name" (tokenizers)
                # costs two literal searches ("class_name", "chat_template"),
                # each about half a second per GiB.
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:  # mapped, not read: any size
                    return structural(path, path, m)

            return each_check(path, [
                lambda: safetensors_findings(path, f, st.st_size, head),
                *([structure] if structured else []),
                lambda: scan_open_file(path, f, head, st.st_size, legacy_ok, structured)])

    return each_check(path, [scan_open])


def scan_open_file(path: str, f, head: bytes, size: int, legacy_ok: bool, structured: bool) -> list[dict]:
    """scan_file's other checks on an open regular file. head is its first
    512 bytes; structured says that structural has read it."""
    # Archives are opened from disk and read member by member (each
    # bounded), so the size of the file does not matter.
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (legacy_ok and zipfile.is_zipfile(path)):
        try:
            with zipfile.ZipFile(path) as z:
                return scan_zip(path, path, z, 0, "")
        except Exception as exc:
            return [not_scanned(path, f"zip archive could not be opened ({type(exc).__name__})")]
    if len(head) > 262 and head[257:262] == b"ustar":
        try:
            with tarfile.open(path) as t:
                return scan_tar(path, path, t, 0, "")
        except Exception as exc:
            return [not_scanned(path, f"tar archive could not be opened ({type(exc).__name__})")]
    kind = unread_archive(head) or legacy_ok and unread_stream(head)
    if kind:
        return [not_scanned(path, f"{kind} archive format is not read")]
    is_stream = unwrap(head)[0] is not None or head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00"
    if is_stream or head[:6] == b"\x93NUMPY" or looks_like_pickle(head, legacy_ok):
        if size > MAX_BYTES:  # this path reads the whole file into memory
            return [not_scanned(path, f"larger than the {MAX_BYTES}-byte limit for content read into memory")]
        f.seek(0)
        return scan_bytes(path, path, f.read(), legacy_ok)
    if structured:
        return []
    if legacy_ok and head[:1] in START_OPS:  # walked in place, so large weights cost no memory
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return findings_for(path, m, strict=False, named_only=True)
    return []


MODULE_FILE = re.compile(r"(?:\.(?:cpython-|cp|abi|pypy)[\w-]*)?\.(?:pyw?|pyc|so|pyd)\Z")

# Where packages are installed. Nothing is run from inside these directories,
# and the pickles in them are the packages' own test data.
INSTALLED = {"site-packages", "dist-packages"}


class Entries:
    """What Python can import from one directory: subdirectories (with their
    own entries where those are known), and the first file of each module, by
    its name without the extension. The names are in their exact case, as the
    import system compares them."""
    __slots__ = ("dirs", "modules")

    def __init__(self):
        self.dirs: dict[str, "Entries | None"] = {}
        self.modules: dict[str, str] = {}

    def add(self, name: str) -> None:
        stem, dot, rest = name.partition(".")
        if MODULE_FILE.fullmatch(dot + rest):
            self.modules[stem] = min(name, self.modules.get(stem, name))


class Shipped:
    """Finds modules that lie beside a model. Python looks in the directory a
    program starts in before the installed packages, so a pickle that names
    such a module can run the shipped file, under a name of the standard
    library as well."""

    def __init__(self):
        self.listings: dict[str, "Entries | None"] = {}

    def entries(self, d: str) -> "Entries | None":
        """The entries of directory d, or None when it cannot be read."""
        if d not in self.listings:
            made = Entries()
            try:
                with os.scandir(d or ".") as found:
                    for e in found:
                        try:
                            if e.is_dir():
                                made.dirs[e.name] = None
                            elif e.is_file():
                                made.add(e.name)
                        except OSError:  # a link that leads to itself
                            continue
            except OSError:
                made = None
            self.listings[d] = made
        return self.listings[d]

    def below(self, here: Entries, d: str, name: str) -> "Entries | None":
        """The entries of the subdirectory name of d, whose entries are here."""
        return self.entries(os.path.join(d, name))

    def places(self, path: str, top: str):
        """The directories a module of the pickle at path is looked for in,
        with their entries: its own, then those above it up to top."""
        d, last = os.path.dirname(path), None
        while d != last:
            yield d, self.entries(d)
            last = d
            if top and d != top and len(d) > len(top):
                d = os.path.dirname(d)

    def files(self, here: Entries, d: str, modules: "list[tuple[list[str], int]]"):
        """The first file that importing each module runs when d is on the
        path, or "": a package's __init__ runs before its modules, and a
        package that cannot be read counts as one that has an __init__.
        modules are sorted, each with the number of leading parts it shares
        with the one before, which are looked up once."""
        trail, end, hit = [(here, d)], 0, ""  # the packages gone through, the part the search ended at, the file there
        for parts, same in modules:
            if end < same:
                yield hit
                continue
            del trail[same + 1:]
            end, hit = same, ""
            while end < len(parts):
                (at, where), part = trail[end], parts[end]
                package = part in at.dirs
                inside = self.below(at, where, part) if package else None
                sub = os.path.join(where, part)
                if package and (inside is None or "__init__" in inside.modules):
                    hit = os.path.join(sub, inside.modules["__init__"]) if inside else sub
                elif part in at.modules:
                    hit = os.path.join(where, at.modules[part])
                if hit or not package:
                    break
                trail.append((inside, sub))  # a directory without __init__ is a package too
                end += 1
            yield hit

    def findings(self, location: str, path: str, top: str, found: list[dict], member: str = "") -> list[dict]:
        """A finding for each shipped file that the pickle at path imports,
        from its directory up to top. found holds the findings for it; member
        names it in an archive."""
        named = {}  # module -> the global that names it
        for f in found:
            if f["detection_id"] == "CG-SC-009":
                for g in unlisted(f["attributes"]["globals"]):
                    named.setdefault(split(g)[0], g)
        order = sorted((mod.split("."), mod) for mod in named)
        modules, before = [], []
        for parts, _ in order:
            same = next((i for i, (a, b) in enumerate(zip(parts, before)) if a != b), min(len(parts), len(before)))
            modules.append((parts, same))
            before = parts
        hits: dict[str, str] = {}  # shipped file -> the global that reaches it
        reached = set()            # modules found in a directory nearer to the model
        for d, here in self.places(path, top) if named else ():
            if here is None or not (here.dirs or here.modules) or not INSTALLED.isdisjoint(re.split(r"[\\/]", d)):
                continue
            for (_, mod), hit in zip(order, self.files(here, d, modules)):
                if hit and mod not in reached:
                    reached.add(mod)
                    hits.setdefault(hit, named[mod])
        out = []
        for hit, full in sorted(hits.items(), key=lambda h: h[1]):
            shipped = os.path.relpath(hit, top or os.path.dirname(path)) if not member else hit
            f = {"detection_id": "CG-SC-001", "severity": "high", "location": location, "evidence": one_line(full),
                 "message": f"pickle imports {one_line(full)}, and {one_line(shipped)} is shipped with the model: "
                            "loading the file can run that code" + (f" (in {member})" if member else "")}
            if member:
                f["attributes"] = {"member": member}
            out.append(f)
        return out


def member_parts(name: str) -> list[str]:
    """The path of an archive member below the directory it is unpacked into."""
    return os.path.normpath(name.replace("\\", "/")).lstrip("/").split("/")


class ShippedInArchive(Shipped):
    """The same for the members of one archive, as they lie once unpacked."""

    def __init__(self, names: list[list[str]]):
        super().__init__()
        self.root = Entries()
        for *above, name in names:
            at = self.root
            for part in above:
                at = at.dirs.get(part) or at.dirs.setdefault(part, Entries())
            at.add(name)

    def below(self, here: Entries, d: str, name: str) -> "Entries | None":
        return here.dirs[name]

    def places(self, path: str, top: str):
        found, at, d = [(top, self.root)], self.root, top
        for part in member_parts(path)[:-1]:
            at = at.dirs.get(part)
            if at is None:
                break  # an archive in this one, with a listing of its own
            d = os.path.join(d, part)
            found.append((d, at))
        yield from reversed(found)


def shipped_in_archive(location: str, names: list[str], member: str, found: list[dict], debug: "set[str]" = frozenset()) -> list[dict]:
    """Findings for the pickles in an archive (found holds what was found in
    it) whose modules lie in the same archive, its files being names. member
    is the archive's own place in the file at location. debug names the pickles that are not looked at: a TorchScript
    archive holds `D/code/x/torch.py.debug_pkl` beside the source `torch.py`, which is no module of Python: torch reads
    the pickle with its own unpickler, which imports nothing. What such a pickle imports is still judged by name."""
    pickles = [f for f in found if f["detection_id"] == "CG-SC-009" and f["attributes"].get("member") not in debug]
    if not pickles or (member or location).lower().endswith(".whl"):  # a wheel is installed, not run where it lies
        return []
    paths = [member_parts(n) for n in names]
    shipped, out = ShippedInArchive([p for p in paths if len(p) <= MAX_LEVELS]), []
    if any(len(p) > MAX_LEVELS for p in paths):
        out.append(not_scanned(location, f"archive member lies more than {MAX_LEVELS} directories deep: "
                                         "not checked for a module shipped with the model", member))
    for f in pickles:
        at = f["attributes"]["member"]
        out += shipped.findings(location, at[len(member) + 1:] if member else at, "", [f], at)
    return out


def scan(target: str) -> list[dict]:
    shipped = Shipped()
    if os.path.isfile(target):
        found = scan_file(target)
        return found + shipped.findings(target, target, "", found)
    target = target.rstrip(os.sep) or target
    out = []

    def unreadable(err: OSError) -> None:
        out.append(not_scanned(err.filename or target, f"directory could not be read ({err.strerror or type(err).__name__})"))

    for root, dirs, files in os.walk(target, onerror=unreadable):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(files):
            found = scan_file(os.path.join(root, fn))
            out += found + shipped.findings(os.path.join(root, fn), os.path.join(root, fn), target, found)
    return out


def main() -> int:
    target = os.environ.get("CIGUA_TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
    if not target:
        print("CIGUA_TARGET is not set", file=sys.stderr)
        return 2
    for f in scan(target):
        sys.stdout.write(json.dumps(f) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
