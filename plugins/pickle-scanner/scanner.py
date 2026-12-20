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
  ``.jinja`` files in a model directory), read as written and with names built
  from string parts joined (``'__glo' ~ 'bals__'``, ``|attr``, subscripts),
  string filters and methods, ``%``, ``*``, slices and indexes, and
  ``{% set %}`` and ``{% with %}`` values, ``{% raw %}`` text skipped (B376),
  and the bounded set of literal values each name may hold: loop targets
  over literal lists, macro arguments and defaults, ``namespace()`` and
  ``dict()`` keywords, dict literals, both branches of ``{% if %}`` and of a
  conditional expression (B565),
  ONNX external data that points outside the model directory, a TensorFlow
  graph (``.pb``, ``.pbtxt``) that holds a WriteFile or ReadFile operation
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
                      ONNX path traversal; TensorFlow WriteFile; invalid safetensors header; not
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
import fnmatch
import io
import json
import lzma
import mmap
import os
import pickletools
import re
import stat
import struct
import sys
import tarfile
import zipfile
import zlib

EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".npy", ".npz",
              ".model", ".sav", ".p", ".pck", ".pb", ".dat", ".data", ".weights"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 2 * 1024**3
MAX_DECOMPRESSED = 512 * 1024**2  # per compressed stream or archive member
MAX_DEPTH = 3                     # nested containers (gz in zip in tar ...)
MAX_MEMBERS = 10000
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
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer",
    "numpy.ndarray", "numpy.dtype", "numpy.ma.core.MaskedArray", "numpy.ma.core._mareconstruct",
    "numpy.matrix", "numpy.random._pickle.__randomstate_ctor", "numpy.random._pickle.__generator_ctor",
    "numpy.random._pickle.__bit_generator_ctor", "numpy.random.__RandomState_ctor",
    "torch.Tensor", "torch.Size", "torch.device", "torch.dtype", "torch._tensor._rebuild_from_type_v2",
    "torch.nn.parameter.Parameter", "torch.nn.parameter.UninitializedParameter",
    "torch.torch_version.TorchVersion",
    # plain holders of values that training code pickles with its arguments
    "argparse.Namespace", "accelerate.utils.deepspeed.HfDeepSpeedConfig",
    # functions that a metric keeps by name: each reduces the tensor it is given
    "torchmetrics.utilities.data.dim_zero_cat", "torchmetrics.utilities.data.dim_zero_max",
    "torchmetrics.utilities.data.dim_zero_mean", "torchmetrics.utilities.data.dim_zero_min",
    "torchmetrics.utilities.data.dim_zero_sum", "torchmetrics.metric.jit_distributed_available",
}
for _b in ("set", "frozenset", "slice", "complex", "bytearray", "range", "dict", "list", "tuple", "bytes",
           "int", "float", "str", "bool", "object", "long", "unicode"):
    SAFE_EXACT.add("builtins." + _b)
    SAFE_EXACT.add("__builtin__." + _b)

_CLASS = re.compile(r"^[A-Z][A-Za-z0-9]*$")                 # CamelCase class name
_REBUILD = re.compile(r"^(_rebuild_|_reconstruct|__pyx_unpickle|_unpickle_|_new_|__reduce)")
_NP_SCALAR = re.compile(r"^(bool_?|u?int(8|16|32|64|c|p)?|u?long(long)?|float(16|32|64|128)?|"
                        r"complex(64|128|256)?|str_|bytes_|object_|datetime64|timedelta64|void|generic|number)$")
# Packages whose pickles are made of classes and rebuild helpers: a name is
# safe only when it looks like one of those (never a lowercase function).
# torch.float32 and its kind: dtype objects, which a pickle can name but not call.
_TORCH_DTYPE = re.compile(r"^(b?float(16|32|64)|u?int(8|16|32|64)|complex(32|64|128)|qu?int(8|32)|quint(4x2|2x4)|"
                          r"half|float|double|short|int|long|bool|cfloat|cdouble)$")
_CLASS_PACKAGES = ("torch.nn.", "torch.optim.", "torch.distributions.", "torch.ao.nn.", "torch.quantization.",
                   "sklearn.", "scipy.sparse.", "scipy.stats.", "pandas.core.", "pandas._libs.",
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
LOADED = "bytes loaded by " + LOADER
BYTES_OPS = {"BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"}
TORCH_MAGIC = b"\x80\x02\x8a\nl\xfc\x9cF\xf9 j\xa8P\x19."  # the first pickle of torch's legacy format
TORCH_LEGACY_PICKLES = 5  # magic number, protocol, system info, the object, storage keys; raw storage follows
_LOADER_REF = _Mute()  # the loader itself on the modelled stack
_EMPTY = _Mute()       # an empty container no other value refers to, made a _Box when something does
_NUMBERS = _Mute()     # a tuple of values without text
_RAW = _Mute()         # a bytes literal without text, or a tuple of that one literal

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
    __slots__ = ("text", "odd", "refs", "deep", "command", "up", "made")

    def __init__(self, made: tuple = ()):
        self.text = ""      # the first text held directly
        self.odd = ""       # the first text held directly that could be a command
        self.refs = ()      # the globals held directly; for arguments, also what made the objects in them
        self.deep = 0       # 1 when it holds a literal without text, 2 for a container or the result of a call
        self.command = ""   # the first text that could be a command, at any depth
        self.up = None      # a _Box, the name of a class, or a dict with them as keys
        self.made = made    # for a result: the names of what was called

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
    __slots__ = ("imports", "error", "payloads", "seen", "called", "kept", "given", "misused", "ratings", "paths", "shown", "built")

    def __init__(self):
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
                continue
            kept = True
            if isinstance(v, _Box):
                box.deep = 2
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
        if not self.hold(box, items):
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
        if isinstance(func, _Box):
            for name in func.made:
                self.misused[name] = "calls an object made by {}"
        names = (func.name,) if isinstance(func, _Ref) else ()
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

    def add(self, into, items):
        """Records that items are added to the value into, with append, extend,
        update or an assignment; the value then."""
        if into is _EMPTY:
            box = _Box()
            return box if self.hold(box, items) else _EMPTY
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

    def only_built(self, full: str) -> bool:
        """Whether all the pickle does with the global is make objects of it
        with NEWOBJ, which the unpickler refuses for anything but a class."""
        return not self.error and 0 < self.shown.get(full, 0) == self.built.get(full, 0)

    def split(self, full: str) -> tuple[str, str]:
        """The module and the name of an import. The name may be a path."""
        if full in self.paths:
            return full[:-len(self.paths[full]) - 1], self.paths[full]
        return split(full)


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
    if full in SAFE_EXACT:
        return True
    ours = _in_class_packages(module) and BORROWED.isdisjoint(name.split("."))
    outer, _, last = name.rpartition(".")
    if outer:  # a path: a class inside a class, or a rebuild helper of one, and nothing else
        return ours and _is_class(outer) and (_is_class(name) or _REBUILD.match(last) is not None)
    if module == "numpy" and _NP_SCALAR.match(name):
        return True
    if module == "torch" and (name.endswith("Storage") or name.endswith("Tensor") or _TORCH_DTYPE.match(name)):
        return True
    if module in ("torch._utils", "torch._tensor") and name.startswith("_rebuild_"):
        return True
    if module == "torch.jit._pickle" and (name.startswith("build_") or name.startswith("restore_")):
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


def _stack_effect(stack: list, op) -> None:
    to_mark, values, pushed = _EFFECTS.get(op.name) or _effect(op)
    if to_mark:
        while stack and stack.pop() is not _MARK:  # everything above the topmost MARK, and the MARK
            pass
    for _ in range(values):  # with a MARK: the items below it (APPENDS, SETITEMS)
        _pop(stack)
    stack.extend(pushed)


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


def pickle_globals(data) -> tuple[list[str], str | None]:
    """Return (imports, error) for bytes or an mmap (walked in place, any
    size). Handles concatenated pickles (multiple STOPs)."""
    w = walk(data)
    return w.imports, w.error


def walk(data, count: int | None = None) -> Walk:
    """Walk every concatenated pickle in data, or exactly the first count
    (fewer is an error; what follows them is not read).

    The unpickler's stack and memo are modelled, so STACK_GLOBAL names the two
    values really on the stack. An operand that is not a known str (computed at
    load time, say) is recorded as <unknown>, which is never on the safe list."""
    w = Walk()
    found = w.imports
    stream = data if isinstance(data, mmap.mmap) else io.BytesIO(data)
    stream.seek(0)
    done = 0
    while stream.tell() < len(data) and done != count:
        stack: list = []
        memo: dict[int, object] = {}

        def push(value):  # a value from the memo or under DUP: the loader may come back this way
            w.seen += value is _LOADER_REF
            if isinstance(value, _Ref):
                w.shown[value.name] = w.shown.get(value.name, 0) + 1
            stack.append(value)

        try:
            for op, arg, _pos in genops(stream):
                name = op.name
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
                    stack.append(args)
                elif name == "TUPLE":
                    stack.append(w.arguments(_above_mark(stack)))
                elif name == "EMPTY_TUPLE":
                    stack.append(None)
                elif name in ("EMPTY_LIST", "EMPTY_DICT", "EMPTY_SET"):
                    stack.append(_EMPTY)
                elif name in ("LIST", "DICT", "FROZENSET"):
                    box = _Box()
                    stack.append(box if w.hold(box, _above_mark(stack)) else _EMPTY)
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
                    stack.append(w.call(func, args))
                elif name == "NEWOBJ_EX":
                    kwargs, args, func = _pop(stack), _pop(stack), _pop(stack)
                    if isinstance(func, _Ref):
                        w.built[func.name] = w.built.get(func.name, 0) + 1
                    stack.append(w.call(func, args, kwargs))
                elif name == "OBJ":
                    args = _above_mark(stack)
                    stack.append(w.call(args[0] if args else None, w.arguments(args[1:])))
                elif name == "BUILD":
                    state, obj = _pop(stack), _pop(stack)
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
                else:
                    _stack_effect(stack, op)
                if name == "STOP":
                    break
        except Exception as exc:  # malformed or truncated: suspicious by itself
            w.error = f"{type(exc).__name__}: {exc}"
            return w
        done += 1
        # Skip padding between concatenated pickles.
        rest = stream.read(1)
        if not rest:
            break
        stream.seek(-1, io.SEEK_CUR)
    if count is not None and done < count:
        w.error = f"{done} of {count} pickles"
    return w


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
                 depth: int = 0) -> list[dict]:
    """Findings for one pickle stream. With strict=False (a file selected by
    sniffing only) a stream that does not parse and imports nothing is ignored.
    With named_only (a model file whose first byte merely could start a
    pickle), only globals named by known strings count: an extension code or a
    computed operand fails at load time unless a named global ran first, and
    raw weights produce them by chance."""
    return walk_findings(location, walk(data), strict, member, named_only, depth)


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
    if err:
        add("medium", f"pickle could not be fully parsed ({err}); possibly obfuscated")
    if imports:
        attrs = {"globals": ",".join(listed(i) for i in sorted(set(imports)))}
        if member:
            attrs["member"] = member
        out.append({"detection_id": "CG-SC-009", "severity": "info", "location": location,
                    "message": f"{len(set(imports))} import(s) in pickle" + where, "attributes": attrs})
    return out + (loaded or [])


_UNREAD_ARCHIVES = ((b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"))
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def unread_archive(head: bytes) -> str:
    """The name of an archive format the standard library cannot open, or ""."""
    for magic, kind in _UNREAD_ARCHIVES:
        if head.startswith(magic):
            return kind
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


def not_scanned(location: str, reason: str, member: str = "") -> dict:
    """Content the scanner could not read in full. An unscanned file is not a
    clean one: high severity fails the default gate (fail closed)."""
    attrs = {"not_scanned": reason}
    if member:
        attrs["member"] = member
    return {"detection_id": "CG-SC-001", "severity": "high", "location": location,
            "message": f"not scanned: {reason}" + (f" (in {member})" if member else ""), "attributes": attrs}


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
# Names built from parts are read in at most this many tokens of template
# code per file: about 3 s at worst, some fifty times a large
# real template. Past it the file fails closed (high), as past MAX_TEMPLATE.
MAX_TEMPLATE_TOKENS = 1_000_000
# A name holds at most this many literal values (the items of a literal
# loop, the arguments of a macro's calls, the branches of an {% if %} or a
# conditional expression), and one block is read at most this many times
# over the values it reads; statements nest at most
# MAX_TEMPLATE_DEPTH deep. Past either the file fails closed, as past the
# token budget.
MAX_TEMPLATE_VALUES = 16
MAX_TEMPLATE_DEPTH = 100
TEMPLATE_UNREAD = f"has more than {MAX_TEMPLATE_TOKENS} tokens of code: names built from parts were not read to the end"
# An attribute name built from literals by an operation the reader
# does not compute (a macro's output, a {% set %} block with code, and/or,
# an unfolded filter or method): it fails closed (high), as past the budget.
TEMPLATE_UNSURE = "builds an attribute name from literals in a way the reader does not compute: it may be a sandbox escape"
TEMPLATE_TOO_LONG = f"is longer than the {MAX_TEMPLATE}-byte limit: it was read only to the limit"
GGUF_MAX_STRINGS = 1 << 24  # GGUF keys and strings walked per file: about 3 s
TEMPLATE_AFTER_STRINGS = (f"follows GGUF metadata that was not read (more than {GGUF_MAX_STRINGS} keys and strings, "
                          "or an entry that does not parse): it was not read whole")
TEMPLATE_NOT_READ = (TEMPLATE_UNREAD, TEMPLATE_UNSURE, TEMPLATE_TOO_LONG, TEMPLATE_AFTER_STRINGS)
_JSON_KEY = re.compile(rb'"\s*:\s*')
_JSON_STRING = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"', re.S)
_JSON_PART = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"|[\[\]{}]', re.S)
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


# Jinja builds a name from parts: it joins adjacent string
# literals and ~ or +, decodes backslash escapes in a literal, formats with %,
# applies the string filters and methods (join, format, replace, reverse,
# lower, upper, str.format, ...), * and slices and indexes, reads a name
# {% set %} or {% with %} gave a literal value, skips {% raw %} text,
# and reads x|attr('n') and x['n'] as x.n. Template code is read as Jinja's
# lexer splits it: a block ends at its close delimiter outside strings and
# brackets, so a quote or a "}}" in the text or in a string can neither hide
# code nor end a block. The reader is one pass over the tokens with a stack
# for brackets and code kept as a tree flattened once, so its time is linear
# in the template at any nesting depth.
_JINJA_OPEN = re.compile(r"\{[{%#]")
# A name is a Unicode identifier, as Jinja's lexer reads one ({% set é = ... %}).
_JINJA_TOKEN = re.compile(r"""\s*(?:(?P<s>'(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)|(?P<n>[^\W\d]\w*)|"""
                          r"""(?P<d>\d+(?![\w.]))|(?P<o>\}\}|%\}|//|\*\*|[=!<>]=|\S))""", re.S)
# {% set x = ... %}, {% set ns.x = ... %}, {% set a, b = ... %}, {% with x =
# ..., y = ... %}, and the block {% set x %}...{% endset %}.
_JINJA_SET = re.compile(r"\s*[-+]?\s*(set|with)\s+([^\W\d]\w*(?:\s*\.\s*[^\W\d]\w*)?"
                        r"(?:\s*,\s*[^\W\d]\w*)*)\s*(=|(?=[-+]?%\}))")
_JINJA_KWARG = re.compile(r"\s*=(?!=)")  # a name before "=" is assigned or a keyword, not read
_JINJA_ENDSET = re.compile(r"\{%[-+]?\s*endset\s*[-+]?%\}")
_JINJA_ENDMACRO = re.compile(r"\{%[-+]?\s*endmacro\b")
# {% raw %} text runs to the first {% endraw %}, quotes and all, as Jinja's
# lexer reads it.
_JINJA_RAW = re.compile(r"[-+]?\s*raw\s*[-+]?%\}")
_JINJA_ENDRAW = re.compile(r"\{%[-+]?\s*endraw\s*[-+]?%\}")
_JINJA_SPACE = re.compile(r"\s+")
_JINJA_WORDS = frozenset(("and", "or", "not", "in", "is", "if", "else", "elif", "for", "set", "with", "true", "false",
                          "none", "True", "False", "None", "recursive", "endif", "endfor", "macro", "call", "import"))
_JINJA_SLICE = re.compile(r"(-?\d*):(-?\d*)(?::(-?\d*))?")
# A value computed from literals is kept up to MAX_LITERAL characters: past
# it, its first and last halves around a NUL (no listed name holds one), so
# a name built where two values meet is still read, and no fold costs more
# than a few times the bound however values are reused (a {% set a = a ~ a %}
# chain doubles nothing). A tuple of more characters is not a literal.
MAX_LITERAL = 256
_JINJA_WIDTH = re.compile(r"%[-+ #0]*[1-9*]|%[^%]*\.[1-9*]")  # '%999999999s' would build a huge string
# A str.format field: an index or a name, and a spec of at most three-digit
# widths ("{:_^11}"); attribute and item access ("{0.__class__}") is refused.
_JINJA_FIELD = re.compile(r"\{(?:\d*|[A-Za-z_]\w*)(?:![rsa])?(?::(?:[^{}\d]|\d{1,3}(?!\d))*)?\}")
_JINJA_WIDE = ("center", "ljust", "rjust", "zfill", "expandtabs")  # their int argument is a width
# Filters and str methods applied to literals: the name and its function (a
# method's, when it differs from the filter's, under "." and its name).
_JINJA_FOLDS = {
    ".format": lambda v, *a: _str_format(v, a), "list": tuple, "safe": str, "e": str, "escape": str,
    "forceescape": str, "casefold": str.casefold, "removeprefix": str.removeprefix,
    "removesuffix": str.removesuffix, "center": str.center, "ljust": str.ljust, "rjust": str.rjust,
    "zfill": str.zfill, "expandtabs": str.expandtabs, "split": lambda v, *a: tuple(v.split(*a)),
    "rsplit": lambda v, *a: tuple(v.rsplit(*a)), "partition": str.partition, "rpartition": str.rpartition,
    "lower": str.lower, "upper": str.upper, "capitalize": str.capitalize, "title": str.title,
    "swapcase": str.swapcase, "strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip, "trim": str.strip,
    "replace": str.replace, "string": str, "reverse": lambda v: v[::-1],
    "first": lambda v: v[0], "last": lambda v: v[-1],
    "join": lambda v, sep="": v.join(sep) if type(v) is str and type(sep) is tuple else sep.join(v),
    "format": lambda v, *a: _format(v, a),
}
# The classes of a value the reader does not fold. A value computed
# from a literal by an operation it does not compute is a _Built; a value of
# the template's context (messages, tools, a loop over them, and what only
# selects or reshapes them) is a plain code tree. A literal contributes when
# it has a letter or an underscore (digits, spaces and punctuation build no
# name), and so does a Jinja object, whose text has its own ("<function
# generate_lorem_ipsum ...>"); a call of one of _JINJA_TEXT_CALLS, or of a
# macro of the template, renders text.
_JINJA_GLOBALS = frozenset(("lipsum", "cycler", "joiner", "namespace", "dict", "range", "self", "caller", "loop",
                            "varargs", "kwargs", "super"))
_JINJA_TEXT_CALLS = frozenset(("lipsum", "cycler", "joiner", "caller", "loop", "super", "dict", "namespace"))
_NAME_CHAR = re.compile(r"[^\W\d]")
_JINJA_FLOW = frozenset(("~", "+", "*", "%"))  # the operators that carry characters into a string
_JINJA_TESTS = frozenset(("==", "!=", "<", ">", "<=", ">=", "in", "is", "not"))  # their result is a bool
_JINJA_CHOICE = frozenset(("if", "else", "and", "or"))  # their result is one of their operands
# Filters and methods whose result is a number or a bool, and those whose
# string arguments do not reach their result (a test, a separator to split
# at, characters to strip, a filter name). Any other filter or method on a
# context value builds a string (join, format, replace).
_JINJA_NUMERIC = frozenset(("length", "count", "int", "float", "abs", "round", "wordcount", "startswith", "endswith",
                            "isdigit", "isalpha", "isalnum", "isspace", "islower", "isupper", "isnumeric", "find",
                            "rfind", "index", "rindex"))
_JINJA_FLOWLESS = _JINJA_NUMERIC | frozenset((
    "map", "select", "reject", "selectattr", "rejectattr", "groupby", "sort", "dictsort", "unique", "items", "list",
    "first", "last", "tojson", "trim", "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "lower", "upper",
    "title", "capitalize", "string", "safe", "e", "escape", "reverse", "keys", "values", "min", "max", "sum", "attr"))
_JINJA_PICK = frozenset(("get", "default", "d"))  # their result is one of their inputs (get's key does not reach it)
# Filters that read an attribute named by an argument: attribute=, and the
# first argument of selectattr, rejectattr and groupby.
_JINJA_ATTR_FILTERS = frozenset(("map", "selectattr", "rejectattr", "groupby", "sort", "unique", "sum", "min", "max"))
# Filters whose attribute is also a positional argument, at this index among
# the positional arguments (Jinja 3.1: sort(value, reverse, case_sensitive,
# attribute), sum(iterable, attribute, start), unique/min/max(value,
# case_sensitive, attribute)). selectattr, rejectattr, groupby and map take
# theirs first and are handled on their own below.
_JINJA_ATTR_POS = {"sort": 2, "sum": 0, "unique": 1, "min": 1, "max": 1}
# Methods that change a list or dict in place: the reader cannot
# follow the change, so once one is called on a tracked name the reader no
# longer trusts the literal it folded for that name (x.append('bals__')).
_JINJA_MUTATORS = frozenset(("append", "extend", "insert", "remove", "pop", "clear", "sort", "reverse",
                             "add", "discard", "update", "setdefault", "popitem",
                             "__setitem__", "__delitem__", "__iadd__"))


class _Built:
    """A value computed from literals by an operation the reader does not
    fold (B565): a macro's output, a {% set %} block with code, caller(), an
    unfolded operator, filter, method or call given a literal, or a Jinja
    object's text. Where Jinja reads it as an attribute name the file fails
    closed. code is its code tree; rows the items of a literal list of
    non-strings (tuples, ints), so a loop over it is read item by item;
    risky is False when they are ints, which build no name."""
    __slots__ = ("code", "rows", "risky")

    def __init__(self, code, rows=None, risky=True):
        self.code, self.rows, self.risky = code, rows, risky


def _is_name(x) -> bool:
    """Whether x is a bare name operand, as read_once writes one."""
    return type(x) is list and len(x) == 1 and type(x[0]) is str


def _is_kwarg(e) -> bool:
    """Whether element e is a keyword argument k=v."""
    return type(e) is list and len(e) == 3 and _is_name(e[0]) and e[1] == "="


def _contributes(x, ctx) -> bool:
    """Whether operand x can put characters of a name into what is built
    from it: a _Built, a literal with a letter or an underscore, a namespace
    or a Jinja object or macro of the template. A code tree of the context
    does not."""
    t = type(x)
    if t is _Built:
        return x.risky
    if t is _Lit:
        v = x.v
        if type(v) is str:
            return bool(_NAME_CHAR.search(v))
        if type(v) is tuple:
            return any(_NAME_CHAR.search(p) for p in v)
        return type(v) is not int
    if t is _NS:
        return True
    return _is_name(x) and (x[0] in _JINJA_GLOBALS or x[0] in ctx.macros)


def _built(x, ctx) -> bool:
    """Whether x is a value Jinja would read as a name the reader cannot
    check: a _Built, or a Jinja object or macro (its text)."""
    return type(x) is _Built and x.risky or _is_name(x) and (x[0] in _JINJA_GLOBALS or x[0] in ctx.macros)


class _Lit:
    """A value Jinja computes from literals: a string, a tuple of them, or
    an int (a count, a width or a format argument)."""
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v


def jinja_literal(s: str) -> str:
    """A string literal's value, its escapes decoded as Jinja's lexer does."""
    if "\\" not in s:
        return s
    try:
        return s.encode("ascii", "backslashreplace").decode("unicode-escape")
    except UnicodeDecodeError:
        return s


def _cut(v: str) -> str:
    """v kept to MAX_LITERAL characters: its halves around a NUL."""
    h = MAX_LITERAL // 2
    return v if len(v) <= MAX_LITERAL else v[:h] + "\x00" + v[-h:]


class _Cut:
    """A tuple of strings of more than MAX_LITERAL characters (B565): its
    first and last MAX_TEMPLATE_VALUES items, each kept as _cut keeps a
    string (all of them when there are at most twice that many), and how
    many there are, so that an item read from either end, the first, the
    last and a loop over a short one are what Jinja reads."""
    __slots__ = ("head", "tail", "n")

    def __init__(self, head, tail, n):
        self.head, self.tail, self.n = head, tail, n

    def item(self, i: int) -> "str | None":
        i += self.n if i < 0 else 0
        if 0 <= i < len(self.head):
            return self.head[i]
        if self.n - len(self.tail) <= i < self.n:
            return self.tail[i - self.n + len(self.tail)]
        return None


def _seq(items: tuple):
    """The literal value of a tuple of strings: the tuple, or past
    MAX_LITERAL characters a _Cut."""
    if sum(map(len, items)) <= MAX_LITERAL:
        return items
    k = MAX_TEMPLATE_VALUES
    if len(items) <= 2 * k:
        return _Cut(tuple(map(_cut, items)), (), len(items))
    return _Cut(tuple(map(_cut, items[:k])), tuple(map(_cut, items[-k:])), len(items))


def _cut_fold(base: str, c: _Cut, a: tuple) -> "_Lit | None":
    """first, last, list, reverse and join on a _Cut; a join of one whose
    middle items are not kept has a NUL where they are."""
    if base in ("first", "last"):
        v = c.item(0 if base == "first" else -1)
        return None if v is None else _Lit(v)
    if base == "list":
        return _Lit(c)
    if base == "reverse":
        return _Lit(_Cut(c.head[::-1], (), c.n) if not c.tail else _Cut(c.tail[::-1], c.head[::-1], c.n))
    if base == "join" and len(a) <= 1 and all(type(x) is str for x in a):
        sep = _cut(a[0]) if a else ""
        return _lit(sep.join(c.head) + (sep + "\x00" + sep + sep.join(c.tail) if c.tail else ""))
    return None


def _lit(v) -> "_Lit | None":
    """A literal of value v, a string kept to MAX_LITERAL characters (_cut)
    and a tuple of strings as _seq keeps it; None for a value that is not a
    string, a tuple of them or a small int."""
    if type(v) is str:
        return _Lit(_cut(v))
    if type(v) is tuple and all(type(p) is str for p in v):
        return _Lit(_seq(v))
    if type(v) is int and abs(v) <= 64 * MAX_LITERAL:
        return _Lit(v)
    return None


def _str_format(v: str, args: tuple) -> str:
    """v.format(*args), refused for a field that reads an attribute or an
    item, or a width of more than three digits."""
    if v.count("{") - 2 * v.count("{{") != len(_JINJA_FIELD.findall(v)):
        raise ValueError("field")
    return v.format(*args)


def _format(v: str, args: tuple) -> str:
    """v % args, as Jinja's format filter and % read them, refused for a
    width or precision."""
    if _JINJA_WIDTH.search(v):
        raise ValueError("width")
    return v % args


def _fold(name: str, v, args) -> "_Lit | None":
    """Filter or method name applied to literal v and arguments, or None. A
    value cut to MAX_LITERAL is not folded, and neither is a replace or join
    that would build more than 64 times the bound."""
    base = name.lstrip(".")
    f = _JINJA_FOLDS.get(name) or _JINJA_FOLDS.get(base)
    a = tuple(x.v for x in args)
    if type(v) is _Dict:
        return _dict_fold(base, v, a)
    if type(v) is _Cut:
        return _cut_fold(base, v, a)
    if any(type(x) in (_Dict, _Cut) for x in a):
        return None
    if type(v) is int:
        return _lit(str(v)) if base == "string" else None
    if name == "map" and type(v) in (str, tuple) and len(a) == 1 and type(a[0]) is str and a[0] in _JINJA_FOLDS:
        # x|map('lower'): the filter on each item
        out = [_fold(a[0], p, ()) for p in v]
        return _lit(tuple(o.v for o in out)) if all(o is not None and type(o.v) is str for o in out) else None
    if f is None or (type(v) is tuple and base not in ("join", "reverse", "first", "last", "list")) or \
            any("\x00" in p for p in (v if type(v) is tuple else (v,)) + a if type(p) is str):
        return None
    if base in ("replace", "join") and sum(len(p) for p in a if type(p) is str) * (len(v) + 1) > 64 * MAX_LITERAL:
        return None
    if base in _JINJA_WIDE and any(type(p) is int and p > 4 * MAX_LITERAL for p in a):
        return None
    try:
        return _lit(f(v, *a))
    except (TypeError, ValueError, IndexError):
        return None


def _repeat(a, b):
    """a * b for a string and a count, refused past 64 times MAX_LITERAL."""
    s, n = (a, b) if type(a) is str else (b, a)
    if type(s) is not str or type(n) is not int or "\x00" in s or len(s) * n > 64 * MAX_LITERAL:
        return None
    return s * n


_INT_OPS = {"+": int.__add__, "-": int.__sub__, "*": int.__mul__, "//": int.__floordiv__, "%": int.__mod__}


def _format_args(v):
    """The right side of literal % v: a tuple, a dict of literal strings and
    ints (B565: '%(a)s' % {'a': 'x'}), or one value."""
    if type(v) is tuple:
        return v
    if type(v) is _Dict:
        if not all(type(x) is _Lit and type(x.v) in (str, int) for x in v.vals):
            raise TypeError("dict")
        return {k: x.v for k, x in zip(v.keys, v.vals)}
    if type(v) not in (str, int):  # a _Cut: not formatted
        raise TypeError("cut")
    return (v,)


def _concat(cur: list) -> list:
    """Fold literal % literal, string * count and int arithmetic (B565), then
    literal ~ literal (an int written as a string) and literal + literal
    (string concatenation does not depend on how the run is grouped)."""
    for ops in (("%", "*", "//"), ("~", "+", "-")):
        out = []
        for x in cur:
            if len(out) >= 2 and type(x) is _Lit and out[-1] in ops and type(out[-2]) is _Lit:
                left, op, v = out[-2].v, out[-1], None
                try:
                    if type(left) is int and type(x.v) is int and op in _INT_OPS:
                        v = _INT_OPS[op](left, x.v)
                    elif op == "%" and "\x00" not in left:
                        v = _format(left, _format_args(x.v))
                    elif op == "*":
                        v = _repeat(left, x.v)
                    elif op == "~" or op == "+" and type(left) is type(x.v) is str:
                        v = (str(left) if type(left) is int else left) + (str(x.v) if type(x.v) is int else x.v)
                except (TypeError, ValueError, ZeroDivisionError):
                    pass
                if type(v) in (str, int) and (r := _lit(v)) is not None:
                    out[-2:] = [r]
                    continue
            out.append(x)
        cur = out
    return cur


_JINJA_CONSTS = frozenset(("true", "false", "none", "True", "False", "None"))
_JINJA_CONST_TEXT = {c: c.capitalize() for c in _JINJA_CONSTS}


def _statement(cur: list) -> bool:
    """Whether pieces start with a word that is not a value: a statement
    ({% for %}, {% if %}), not, or a sign."""
    return type(cur[0]) is str and cur[0] not in _JINJA_CONSTS


def _andor(cur: list, ctx) -> list:
    """x and y, x or y (B565): the value is one of the operands, so a
    reading picks each that is a literal or a _Built in turn (ctx.pick), and
    the rest are kept for the search (ctx.side); a part that is not one
    operand (a comparison, a sum) is settled first. With none of them the
    chain is a context value."""
    if _statement(cur) or not any(p in ("and", "or") for p in cur if type(p) is str):
        return cur
    parts, part = [], []
    for p in cur + ["or"]:
        if p in ("and", "or") and type(p) is str:
            if not part:
                return cur
            got = part if len(part) == 1 else _settle(part, ctx)[0]
            parts.append(got[0] if len(got) == 1 else got)
            part = []
        else:
            part.append(p)
    vals = [p for p in parts if type(p) in (_Lit, _Built)]
    if not vals:
        return [cur]
    pick = vals[ctx.pick(len(vals))] if len(vals) > 1 else vals[0]
    ctx.side.append([p for p in cur if p is not pick])
    return [pick]


def _classed(cur: list, ctx) -> "tuple[list, bool]":
    """An expression of several pieces the reader did not fold, as one
    piece, and whether it contributes (B565): a comparison or test is a bool,
    an operator that carries characters (~, +, *, %) or a choice between
    operands is a _Built when an operand contributes, and anything else
    (arithmetic, a statement) is what it is."""
    words = [p for p in cur if type(p) is str]
    if _statement(cur) or any(w in _JINJA_TESTS for w in words):
        return cur, False
    operands = [p for p in cur if type(p) is not str]
    if any(w in _JINJA_FLOW or w in _JINJA_CHOICE for w in words) and any(_contributes(p, ctx) for p in operands):
        return [_Built(cur)], True
    # ~ always builds a string, and +, * and % do with no int literal: a
    # name spliced from characters of context values (bos_token[7] ~ ...)
    if "~" in words or any(w in _JINJA_FLOW for w in words) and not any(
            type(p) is _Lit and type(p.v) is int for p in operands):
        return [_Built(cur)], True
    return cur, False


def _settle(cur: list, ctx) -> "tuple[list, bool]":
    """The pieces of an element folded where the reader can (_concat,
    _ternary, _andor), and what it cannot classified (_classed), with whether
    the element contributes (B565). A keyword argument k=v and the parts of
    a dict entry or a slice (a: b) are settled each."""
    if not cur:
        return cur, False
    if len(cur) >= 3 and _is_name(cur[0]) and cur[1] == "=":
        val, risky = _settle(cur[2:], ctx)
        return cur[:2] + [val[0] if len(val) == 1 else val], risky
    if any(p == ":" for p in cur if type(p) is str):
        out, risky, part = [], False, []
        for p in cur + [":"]:
            if type(p) is str and p == ":":
                got, r = _settle(part, ctx)
                out += (got[0] if len(got) == 1 else got,) if got else ()
                out.append(":")
                risky, part = risky or r, []
            else:
                part.append(p)
        return out[:-1], risky
    cur = _concat(cur)
    if _statement(cur):
        return cur, False
    cur = _andor(_ternary(cur, ctx), ctx)
    if len(cur) == 1:
        return cur, _contributes(cur[0], ctx)
    return _classed(cur, ctx)


class _Dict:
    """A dict Jinja builds from literals (dict(k=v), {'k': v}): its keys, in
    order, and the literal of each value (None when it is not one)."""
    __slots__ = ("keys", "vals", "_index", "_seq")

    def __init__(self, keys, vals):
        self.keys, self.vals, self._index, self._seq = keys, vals, None, None

    def get(self, k) -> "_Lit | None":
        if self._index is None:
            self._index = {key: i for i, key in enumerate(self.keys)}
        i = self._index.get(k)
        return None if i is None else self.vals[i]

    def seq(self):
        """Its keys, as a tuple literal keeps them (_seq), worked out once."""
        if self._seq is None:
            self._seq = _seq(self.keys)
        return self._seq


class _NS:
    """namespace(k=v, ...): the literal of each keyword (None when it is not one)."""
    __slots__ = ("attrs",)

    def __init__(self, attrs):
        self.attrs = attrs


def _dict_fold(base: str, d: _Dict, a: tuple) -> "_Lit | None":
    """A filter or method on a literal dict: what reads its keys (first,
    list, join, iteration), .keys(), .values() and .get(k)."""
    if base in ("first", "last", "list", "join", "reverse", "keys"):
        return _fold(base if base != "keys" else "list", d.seq(), tuple(_Lit(x) for x in a))
    if base == "values" and all(type(v) is _Lit and type(v.v) is str for v in d.vals):
        return _lit(tuple(v.v for v in d.vals))
    if base == "get" and a and type(a[0]) is str:
        return d.get(a[0])
    return None


def _make_dict(pairs) -> "_Lit | None":
    """The literal of a dict of string keys: a key given twice keeps its
    first place and its last value, as in Python."""
    d = {}
    for k, v in pairs:
        d[k] = v
    return _Lit(_Dict(tuple(d), tuple(d.values())))


def _kwargs(elems) -> "list | None":
    """The (name, literal or None) of each keyword argument k=v, or None
    when an argument is not one."""
    out = []
    for e in elems:
        if not (type(e) is list and len(e) == 3 and type(e[0]) is list and len(e[0]) == 1 and type(e[0][0]) is str
                and e[1] == "="):
            return None
        out.append((e[0][0], e[2] if type(e[2]) in (_Lit, _Built) else None))
    return out


class _Frame:
    """A bracket of a block, or the block: what the bracket is (post), the
    pieces of its current element (operands: _Lit or a code tree; and
    operators and keywords as str), the elements before its commas, and for
    a subscript of a literal its tokens (a slice)."""
    __slots__ = ("post", "cur", "elems", "risky", "comma", "toks")

    def __init__(self, post, toks=None):
        self.post, self.cur, self.elems, self.risky, self.comma, self.toks = post, [], [], [], False, toks

    def end_elem(self, ctx, comma=False):
        """Ends the current element: settled (_settle), with whether it
        contributes in risky (B565). The block's own commas (set a, b = x,
        y) part pieces settled each."""
        if self.post is None and any(type(p) is str and p == "," for p in self.cur):
            cur, risky, part = [], False, []
            for p in self.cur + [","]:
                if type(p) is str and p == ",":
                    cur += _settle(part, ctx)[0] + [","]
                    part = []
                else:
                    part.append(p)
            cur.pop()
        else:
            cur, risky = _settle(self.cur, ctx)
        if cur:
            self.elems.append(cur[0] if len(cur) == 1 and type(cur[0]) is not str else cur)
            self.risky.append(risky)
        self.cur, self.comma = [], self.comma or comma


def _ternary(cur: list, ctx) -> list:
    """A conditional expression (a if c else b, and a chain of them: a if c
    else b if d else e) is the value of one of its branches (B565): a branch
    that is a literal, each in a reading of its own when several are
    (ctx.pick); the conditions and the other branches are kept for the
    search (ctx.side). Anything else is left as it is."""
    if len(cur) < 4 or type(cur[0]) is str or cur[1] != "if":
        return cur
    vals, k = [0], 2  # the index of each branch in cur
    while True:
        j = next((m for m in range(k, len(cur)) if cur[m] == "else"), -1)
        if j < 0 or j + 1 >= len(cur) or type(cur[j + 1]) is str:
            return cur
        vals.append(j + 1)
        if j + 2 == len(cur):
            break
        if cur[j + 2] != "if":
            return cur
        k = j + 3
    lits = [i for i in vals if type(cur[i]) in (_Lit, _Built)]
    if not lits:  # A choice of context values, or of a Jinja object's text
        return [_Built(cur)] if any(_contributes(cur[i], ctx) for i in vals) else [cur]
    pick = lits[ctx.pick(len(lits))] if len(lits) > 1 else lits[0]
    ctx.side.append(cur[:pick] + cur[pick + 1:])
    return [cur[pick]]


def _close(fr: _Frame, ctx):
    """The operand a closed bracket is in its parent."""
    fr.end_elem(ctx)
    elems, (kind, target, name) = fr.elems, fr.post
    lits = bool(elems) and all(type(e) is _Lit for e in elems)
    one = elems[0] if len(elems) == 1 and type(elems[0]) is _Lit and type(elems[0].v) is str else None
    seq = type(target) is _Lit and type(target.v) in (str, tuple) and "\x00" not in target.v
    index = None  # an int subscript: x[2], x[-1]
    if kind == "sub" and len(elems) == 1:
        e = elems[0]
        if type(e) is _Lit and type(e.v) is int:
            index = e.v
        elif type(e) is list and len(e) == 2 and e[0] == "-" and type(e[1]) is _Lit and type(e[1].v) is int:
            index = -e[1].v
    if kind in ("filter", "method") and type(target) is _Lit and (lits or not elems):
        if (v := _fold(("." if kind == "method" else "") + name, target.v, elems)) is not None:
            return v
    if kind == "sub" and one and type(target) is _Lit and type(target.v) is _Dict:
        if (v := target.v.get(one.v)) is not None:  # {'k': v}['k']
            return v
    if index is not None and type(target) is _Lit and type(target.v) is _Cut and (v := target.v.item(index)) is not None:
        return _Lit(v)
    if index is not None and type(target) is _Built and target.rows is not None and -len(target.rows) <= index < len(
            target.rows) and (v := _lit(target.rows[index])) is not None:  # [('a', 'b')][0]
        return v
    if one and (kind == "sub" or kind == "filter" and name == "attr"):
        ctx.formats(target, one.v)
        # A dunder read (__doc__, __name__) is text of Python's own
        attr = [target, "." + one.v]
        return _Built(attr) if one.v.startswith("__") or type(target) is _Built and target.risky else attr
    if index is not None and seq:  # 'abc'[0], ('a', 'b')[-1]
        try:
            return _lit(target.v[index])
        except IndexError:
            pass
    if kind == "sub" and seq and (m := _JINJA_SLICE.fullmatch("".join(fr.toks))):
        return _lit(target.v[slice(*(int(g) if g not in (None, "", "-") else None for g in m.groups()))])
    if kind == "paren" and len(elems) == 1 and not fr.comma:
        return elems[0]
    if kind in ("paren", "list") and lits and (v := _lit(tuple(e.v for e in elems))):
        return v
    callee = target[0] if kind == "call" and type(target) is list and len(target) == 1 and type(target[0]) is str else ""
    if callee in ("dict", "namespace") and (kw := _kwargs(elems)) is not None:
        if callee == "namespace":
            return _NS(dict(kw))
        if (v := _make_dict(kw)) is not None:
            return v
    if kind == "dict" and elems and all(type(e) is list and len(e) == 3 and type(e[0]) is _Lit and type(e[0].v) is str
                                        and e[1] == ":" for e in elems):
        if (v := _make_dict([(e[0].v, e[2] if type(e[2]) in (_Lit, _Built) else None) for e in elems])) is not None:
            return v
    if callee:
        ctx.called(callee, elems)
        if (m := ctx.macros.get(callee)) is not None and m.text is not None:
            return m.text  # A macro whose body is text renders it
    ctx.names(kind, name, elems)
    if kind == "method":
        ctx.formats(target, name)
    code = [] if target is None else [target]
    code.append({"filter": "|" + name + "(", "method": "." + name + "(", "sub": "[", "list": "[", "dict": "{"}.get(kind, "("))
    for e in elems:
        code += (e, ",")
    code[-1 if elems else len(code):] = [{"sub": "]", "list": "]", "dict": "}"}.get(kind, ")")]
    if kind in ("paren", "list") and lits and (kind == "list" or fr.comma):
        rows = tuple(e.v for e in elems)
        if all(type(r) in (str, int) or type(r) is tuple and all(type(p) is str for p in r) for r in rows):
            return _Built(code, rows, any(fr.risky))  # [('a', 'b'), ('c', 'd')], [1, 2]
    return _Built(code) if _builds(kind, name, target, callee, fr.risky, ctx) else code


def _builds(kind: str, name: str, target, callee: str, risky: list, ctx) -> bool:
    """Whether an unfolded bracket is a _Built (B565): a call that renders
    text (a macro, caller(), lipsum(), dict() and namespace() with their
    keyword names) or is given a contributing argument; a filter or method
    on a contributing value, or given a contributing argument that reaches
    its result; a subscript of a contributing value; a list, tuple or dict
    of contributing items. A number, a bool, range() and what only selects
    from the context (selectattr, map, split) are not."""
    if kind == "call":
        if callee in ctx.macros or callee in _JINJA_TEXT_CALLS:
            return True
        return callee != "range" and (_contributes(target, ctx) or any(risky))
    if kind in ("filter", "method"):
        if name in _JINJA_NUMERIC:
            return False
        if _contributes(target, ctx):
            return True
        if name in _JINJA_PICK:  # one of its inputs: built when an argument that reaches it contributes
            return any(risky[1:] if name == "get" else risky)
        return name not in _JINJA_FLOWLESS  # join, format, replace, center on a context value build a string
    if kind == "sub":
        return _contributes(target, ctx)
    return any(risky)


def _sinks(toks: list, macros: dict) -> bool:
    """Whether a block's tokens hold a place where a value can become an
    attribute name: a subscript, attr() or a filter that takes an attribute,
    or a call of a macro or caller(), whose body may hold one."""
    prev = ("", "")
    for k, (kind, tok) in enumerate(toks):
        if tok == "[" and kind == "o" and (prev[0] in ("s", "n", "d") and prev[1] not in _JINJA_WORDS or
                                           prev[1] in (")", "]", "}")):
            return True
        if kind == "n" and prev == ("o", "|") and (tok == "attr" or tok in _JINJA_ATTR_FILTERS):
            return True
        if kind == "n" and (tok in macros or tok == "caller") and toks[k + 1:k + 2] == [("o", "(")]:
            return True
        prev = (kind, tok)
    return False


def _apply(fr: _Frame, pending, ctx) -> None:
    """Filter or attribute pending (x|f, x.n) applied without arguments to
    the operand it follows; ns.x is the literal {% set ns.x %} gave it, and
    {'k': v}.k is v."""
    tgt = fr.cur.pop()
    if pending[0] == "method" and type(tgt) is list and len(tgt) == 1 and (v := ctx.value(tgt[0] + "." + pending[1])):
        fr.cur.append(v)
        return
    if pending[0] == "method" and type(tgt) is _Lit and type(tgt.v) is _Dict and (v := tgt.v.get(pending[1])) is not None:
        fr.cur.append(v)
        return
    v = _fold(pending[1], tgt.v, ()) if type(tgt) is _Lit else None
    if v is None:  # As _builds, for a filter or an attribute without arguments
        n = pending[1]
        if pending[0] == "method":
            ctx.formats(tgt, n)
        v = [tgt, ("|" if pending[0] == "filter" else ".") + n]
        if (n not in _JINJA_NUMERIC and _contributes(tgt, ctx) if pending[0] == "filter" else
                n.startswith("__") or type(tgt) is _Built and tgt.risky or type(tgt) is _Lit and _contributes(tgt, ctx)):
            v = _Built(v)
    fr.cur.append(v)


def _flatten(tree) -> str:
    """A code tree written out, without recursion."""
    out, stack = [], [tree]
    while stack:
        x = stack.pop()
        if type(x) is str:
            out.append(x)
        elif type(x) is list:
            stack.extend(reversed(x))
        elif type(x) is _Built:
            stack.append(x.code)
        elif type(x) is _NS:
            stack.extend(reversed(["namespace("] + [p for k, v in x.attrs.items() for p in (k, "=", v or "?", ",")] + [")"]))
        elif type(x.v) is str:
            out.append("'" + x.v + "'")
        elif type(x.v) is int:
            out.append(str(x.v))
        elif type(x.v) is _Dict:
            stack.extend(reversed(["{"] + [p for k, v in zip(x.v.keys, x.v.vals) for p in (_Lit(k), ":", v or "?", ",")] + ["}"]))
        elif type(x.v) is _Cut:
            out.append("(" + ", ".join("'" + p + "'" for p in x.v.head + ("...",) + x.v.tail) + ")")
        else:
            out.append("(" + ", ".join("'" + p + "'" for p in x.v) + ")")
    return _JINJA_SPACE.sub(" ", " ".join(out)).replace(" .", ".").replace(". ", ".")  # "os . popen"


def _assigned(target: str, elems: list, with_: bool):
    """The names a {% set %} or {% with %} assigns and the literal each gets
    (None when it is not one; a namespace() is _NS): set a = x, set a, b = x,
    y (or a tuple), and with a = x, b = y."""
    pieces, cur = [], []
    for e in ([] if not elems else elems[0] if len(elems) == 1 and type(elems[0]) is list else elems):
        if e == ",":
            pieces.append(cur)
            cur = []
        else:
            cur.append(e)
    pieces.append(cur)
    lit = [p[0] if len(p) == 1 and type(p[0]) in (_Lit, _NS, _Built) else None for p in pieces]
    names = target.split(",")
    if with_:
        yield names[0], lit[0]
        for p in pieces[1:]:
            if len(p) >= 3 and type(p[0]) is list and len(p[0]) == 1 and type(p[0][0]) is str and p[1] == "=":
                yield p[0][0], p[2] if len(p) == 3 and type(p[2]) in (_Lit, _NS, _Built) else None
        return
    if len(names) > 1 and len(lit) == 1 and type(lit[0]) is _Lit and type(lit[0].v) is tuple:
        lit = [_Lit(x) for x in lit[0].v]  # set a, b = ('x', 'y')
    elif len(names) > 1 and len(lit) == 1 and type(lit[0]) is _Built:  # Set a, b = [x, y] or a _Built
        rows = lit[0].rows
        lit = [_lit(x) for x in rows] if rows is not None and len(rows) == len(names) else [lit[0]] * len(names)
    if len(names) > 1 and len(lit) != len(names):
        lit = [None] * len(names)
    yield from zip(names, lit if len(names) > 1 else [lit[0] if len(lit) == 1 else None])


class TemplateTooLong(Exception):
    """Template code past the token budget of one file (MAX_TEMPLATE_TOKENS),
    or past the bounds on values (MAX_TEMPLATE_VALUES) and nesting
    (MAX_TEMPLATE_DEPTH)."""


def template_budget() -> list:
    """The token budget one file's templates share."""
    return [MAX_TEMPLATE_TOKENS]


class _Block:
    """One {{ }} or {% %} block: its tokens (kind, text), where its close
    delimiter starts, its statement keyword, and for a {% set %} or
    {% with %} what it assigns (target, assign, with_) and the literal of a
    block set's text. read is set once it has been read once: every later
    reading takes its tokens from the budget again."""
    __slots__ = ("toks", "end", "kw", "target", "assign", "with_", "text", "read")

    def __init__(self, toks, end, kw, target=None, assign="", with_=False, text=None):
        self.toks, self.end, self.kw, self.target, self.assign, self.with_, self.text, self.read = \
            toks, end, kw, target, assign, with_, text, False


def _jinja_lex(text: str, budget: list) -> list:
    """The blocks of a template, as Jinja's lexer splits them: comments are
    skipped, {% raw %} text is text, and a block ends at its close delimiter
    outside strings and brackets ("}}" in brackets is two "}"). An unclosed
    block runs to the end. Each token takes one from budget."""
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
        if (left := left - 1) < 0:  # a block takes one too, so that empty blocks are bounded
            raise TemplateTooLong
        target, assign, with_ = None, "", False
        if close == "%}" and (s := _JINJA_SET.match(text, i)) and (s.group(3) or s.group(1) == "set"):
            target, assign, with_, i = _JINJA_SPACE.sub("", s.group(2)), s.group(3), s.group(1) == "with", s.end()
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
            toks.append((kind, tok))
        kw = ""
        if close == "%}":
            first = next((t for t in toks if t[1] not in ("-", "+")), ("", ""))
            kw = "set" if target is not None and not with_ else "with" if with_ else first[1] if first[0] == "n" else ""
        lit = None
        if target is not None and not assign or kw == "macro":  # {% set x %}text{% endset %}, a macro's body
            body = (_JINJA_ENDSET if kw != "macro" else _JINJA_ENDMACRO).search(text, end)
            if body and "{" not in text[end + 2:body.start()]:
                # Stripped as {% set x -%} and {%- endset %} strip it, and as
                # trim_blocks may: a name read with too little space around
                # it is reported, never one with too much.
                lit = _lit(text[end + 2:body.start()].strip())
            elif kw != "macro":  # A block with code renders what the reader does not compute
                lit = _Built(["{% set %}"])
        out.append(_Block(toks, end, kw, target, assign, with_, lit))
        pos = end + 2
    budget[0] = left
    return out


# The statements that hold others, and the words that end them or start
# another part (else, elif).
_JINJA_SCOPES = {"if": "endif", "for": "endfor", "macro": "endmacro", "call": "endcall", "with": "endwith"}


def _jinja_tree(blocks: list) -> list:
    """The statements of a template as a tree: each node is (keyword, block,
    parts), where parts are the lists of nodes of each part of a statement
    that holds others ({% if %} and each {% elif %} and {% else %}, a loop
    and its {% else %}). An end tag closes the innermost open statement of
    its kind; one that closes none is skipped, and a statement left open
    runs to the end. More than MAX_TEMPLATE_DEPTH open statements fail
    closed."""
    root = []
    stack = [("", None, [root])]  # (keyword, block, parts)
    for b in blocks:
        kw = b.kw
        if kw in _JINJA_SCOPES:
            node = (kw, b, [[]])
            stack[-1][2][-1].append(node)
            stack.append(node)
            if len(stack) > MAX_TEMPLATE_DEPTH:
                raise TemplateTooLong
        elif kw in ("elif", "else") and any(s[0] in ("if", "for") for s in stack[1:]):
            while stack[-1][0] not in ("if", "for"):
                stack.pop()
            if kw == "elif" and stack[-1][0] != "if":
                stack[-1][2][-1].append(("", b, []))
                continue
            stack[-1][2].append([("", b, [])] if kw == "elif" else [])
        elif kw.startswith("end") and any(s[0] and _JINJA_SCOPES[s[0]] == kw for s in stack[1:]):
            while _JINJA_SCOPES.get(stack[-1][0]) != kw:
                stack.pop()
            stack.pop()
        else:
            stack[-1][2][-1].append(("", b, []))
    return root


class _Choices:
    """The readings of one block (B565): a reading picks one value of each
    name it reads that holds several, and one branch of each conditional
    expression whose branches are both literals; the readings go through
    every choice, depth first. One choice is made the same way wherever the
    reading meets it again (a name read twice has one value)."""

    def __init__(self):
        self.path, self.k = [], 0

    def pick(self, arity: int) -> int:
        if self.k == len(self.path):
            self.path.append([0, arity])
        c = self.path[self.k]
        self.k += 1
        c[1] = arity
        c[0] = min(c[0], arity - 1)
        return c[0]

    def next(self) -> bool:
        del self.path[self.k:]
        self.k = 0
        while self.path and self.path[-1][0] + 1 >= self.path[-1][1]:
            self.path.pop()
        if not self.path:
            return False
        self.path[-1][0] += 1
        return True


def _union(vals) -> "tuple | None":
    """The literals of vals, each once, in order (None: no literal). A value
    that is not a literal (unknown, from the template's context) can build no
    name, so it is left out. Past MAX_TEMPLATE_VALUES the file fails closed."""
    out, seen = [], set()
    for v in vals:
        if v is None:
            continue
        k = (_Built, id(v) if v.rows is not None else v.risky) if type(v) is _Built else (
            type(v.v), id(v.v) if type(v.v) in (_Dict, _Cut) else v.v)
        if k not in seen:
            seen.add(k)
            out.append(v)
    if len(out) > MAX_TEMPLATE_VALUES:
        raise TemplateTooLong
    return tuple(out) or None


class _Reader:
    """Reads a template's statement tree with the literal values each name
    may hold (B565): env maps a name (or ns.attr) to a tuple of literals,
    and a name it lacks is unknown. Changes are logged so that a part of a
    statement can be undone (the branches of an {% if %} start from the same
    values, and the names any of them set hold the union after it) and a
    scope can end ({% for %}, {% with %} and macros keep no {% set %} past
    them, except a namespace attribute). The special tokens the renderer
    passes in (tokens, as template_escape takes them) start with their
    values. Loops over a literal list are read
    once per item, in order, as Jinja runs them; macros are read once their
    calls are known, with each parameter holding the literals of its calls
    and its default. Every reading after a block's first takes its tokens
    from the budget again."""

    def __init__(self, budget: list, tokens: "dict | None" = None):
        self.env, self.log, self.budget = {}, None, budget
        for name, vals in (_UNKNOWN_TOKENS if tokens is None else tokens).items():
            lits = [_Built([name]) if v is None or (x := _lit(v)) is None else x for v in vals]
            self.env[name] = _union(lits if len(lits) <= MAX_TEMPLATE_VALUES else [_Built([name])])
        self.macros, self.side, self.memo, self.choices = {}, [], {}, None
        self.calls, self.active, self.depth = {}, set(), 0
        self.reads, self.unsure, self.poisoned, self.namespaces = set(), False, set(), set()

    # The values of names, with an undo log.

    def set(self, name: str, vals) -> None:
        if self.log is not None:
            self.log.append((name, self.env.get(name)))
        if vals is None:
            self.env.pop(name, None)
        else:
            self.env[name] = vals

    def begin(self):
        saved, self.log = self.log, []
        return saved

    def undo(self, saved) -> dict:
        """Undoes the changes since begin and returns them: each name
        changed, and its value before the undo. Each change takes one from
        the budget, so that the bookkeeping of nested scopes is bounded as
        the reading is."""
        log, self.log = self.log, saved
        if (left := self.budget[0] - len(log)) < 0:
            raise TemplateTooLong
        self.budget[0] = left
        changed = {name: self.env.get(name) for name, _ in log}
        for name, old in reversed(log):
            if old is None:
                self.env.pop(name, None)
            else:
                self.env[name] = old
        return changed

    def keep(self, changed: dict, names=None) -> None:
        """Sets again what changed set (after undo): the namespace
        attributes only, unless names says which."""
        for name, v in changed.items():
            if "." in name if names is None else name in names:
                self.set(name, v)

    # One reading of a block.

    def value(self, name: str):
        self.reads.add(name)
        if name in self.poisoned:
            # A list or dict a mutating method changed (append, sort,
            # update, ...) no longer holds the literal the reader folded, so
            # a name later built from it cannot be computed: fail closed if
            # it reaches an attribute sink, as for any value the reader
            # cannot compute.
            return _Built([name])
        vals = self.env.get(name)
        if not vals and name.endswith("_token"):
            vals = self.env.get(ANY_TOKEN)
        if not vals:
            return None
        if len(vals) == 1:
            return vals[0]
        if name not in self.memo:
            self.memo[name] = self.choices.pick(len(vals))
        return vals[self.memo[name]]

    def pick(self, arity: int) -> int:
        return self.choices.pick(arity)

    def called(self, name: str, elems: list) -> None:
        """A call of a macro of this template, not one being read: the
        parameter each argument binds and its literal (None when it is not
        one), and _DEFAULT for each it leaves to its default, kept for the
        block (block reads the body after it)."""
        m = self.macros.get(name)
        if m is None or name in self.active:
            return
        args, bound = self.calls.setdefault(name, {}), set()
        for i, e in enumerate(elems):
            if type(e) is list and len(e) == 3 and type(e[0]) is list and len(e[0]) == 1 and e[1] == "=":
                p, v = e[0][0], e[2]
            else:
                p, v = m.params[i] if i < len(m.params) else "", e
            if p in m.params:
                if type(v) is _NS and any(type(x) is _Built and x.risky for x in v.attrs.values()):
                    v = _Built([v])
                args.setdefault(p, []).append(v if type(v) in (_Lit, _Built) else None)
                bound.add(p)
        for p in m.params:
            if p not in bound:
                args.setdefault(p, []).append(_DEFAULT)

    def names(self, kind: str, name: str, elems: list) -> None:
        """B565: where Jinja reads an argument as an attribute name, one the
        reader cannot check fails the file closed (unsure). A subscript may
        take a value of the context, as real templates do (messages[i],
        type_map[spec.type]), but no _Built; attr(), attribute= and the
        attribute of selectattr, rejectattr, groupby, sort, unique, sum, min
        and max take literals only, whether named (attribute=) or positional,
        since no real template builds them (and a context value there is a
        name the user picks); so does the filter name of map."""
        if kind == "sub":
            bad = any(_built(e, self) for e in elems)
        elif kind == "filter" and name == "attr":
            bad = bool(elems) and type(elems[0]) is not _Lit
        elif kind == "filter" and name in _JINJA_ATTR_FILTERS:
            pos = [e for e in elems if not _is_kwarg(e)]
            attrs = [e[2] for e in elems if _is_kwarg(e) and e[0][0] == "attribute"]
            if name == "map":
                attrs += pos[:1] + (pos[1:2] if pos and type(pos[0]) is _Lit and pos[0].v == "attr" else [])
            elif name in ("selectattr", "rejectattr", "groupby"):
                attrs += pos[:1]
            elif (i := _JINJA_ATTR_POS.get(name)) is not None and i < len(pos):
                attrs.append(pos[i])
            bad = any(type(a) is not _Lit for a in attrs)
        else:
            return
        self.unsure = self.unsure or bad

    def built_ns(self, name: str) -> bool:
        """Whether an attribute of namespace name holds a built value."""
        return any(type(v) is _Built and v.risky for k, vals in self.env.items() if k.startswith(name + ".")
                   for v in vals)

    def formats(self, target, name: str) -> None:
        """str.format reads the attributes its fields name ("{0.__class__}"),
        so a format string the reader does not compute fails closed."""
        if name in ("format", "format_map") and _built(target, self):
            self.unsure = True

    def charge(self, b: _Block) -> None:
        if b.read:
            if (left := self.budget[0] - len(b.toks) - 1) < 0:
                raise TemplateTooLong
            self.budget[0] = left
        b.read = True

    def readings(self, b: _Block):
        """Each reading of block b: the top frame's elements, and the code
        written out, prefixed for a {% set %}. Past MAX_TEMPLATE_VALUES
        readings, a {% set %}, an {% if %} or an output block with no sink
        (_sinks) sets self.collapsed and is still read to its last reading
        within the token budget, so the code of each is searched, but its
        values are not kept (a namespace alias or ns['x'] would lose a built
        name); any other fails closed."""
        self.charge(b)
        choices, passes, self.collapsed = _Choices(), 0, False
        while True:
            if (passes := passes + 1) > MAX_TEMPLATE_VALUES and not self.collapsed:
                if not (b.kw in ("set", "", "if", "elif") and not (b.kw == "set" and not b.assign) and
                        not _sinks(b.toks, self.macros)):
                    raise TemplateTooLong
                self.collapsed = True
            self.choices, self.memo, self.side = choices, {}, []
            elems = self.read_once(b.toks)
            code = (["set", b.target, "="] if b.target is not None else []) + elems + self.side
            yield elems, _flatten(code)
            if not choices.next():
                return
            self.charge(b)

    def read_once(self, toks: list) -> list:
        """One reading of a block's tokens: literal-only expressions folded,
        a name with a literal value replaced by it (the one this reading
        picks), x|attr('n') and x['n'] written x.n."""
        stack, after, pending, prev = [_Frame(None)], None, None, ""
        for k, (kind, tok) in enumerate(toks):
            fr = stack[-1]
            if fr.toks is not None:
                fr.toks.append(tok)
            if after and kind != "n":  # "|" or "." not before a name
                fr.cur.append(after)
                after = None
            if pending and tok != "(":  # x|f or x.n without arguments
                _apply(fr, pending, self)
                pending = None
            operand = bool(fr.cur) and type(fr.cur[-1]) is not str
            if kind == "n" and tok not in _JINJA_WORDS and k + 3 < len(toks) and toks[k + 1] == ("o", ".") \
                    and toks[k + 2][0] == "n" and toks[k + 2][1] in _JINJA_MUTATORS and toks[k + 3] == ("o", "("):
                self.poisoned.add(tok)  # X.append(...), x.update(...): x is no longer the folded literal
            if kind == "d":
                fr.cur.append(_Lit(int(tok)) if len(tok) < 6 else tok)
            elif kind == "s":
                lit = jinja_literal(tok[1:-1] if len(tok) > 1 and tok[-1] == tok[0] else tok[1:])
                if operand and prev == "s" and type(fr.cur[-1]) is _Lit and type(fr.cur[-1].v) is str:
                    lit = fr.cur.pop().v + lit  # adjacent literals are one
                fr.cur.append(_lit(lit))
            elif kind == "n" and after:
                pending, after = ("filter" if after == "|" else "method", tok), None
            elif kind == "n" and tok in _JINJA_CONST_TEXT:  # True ~ '' is 'True'
                fr.cur.append(_Lit(_JINJA_CONST_TEXT[tok]))
            elif kind == "n":  # a name assigned or a keyword (b = ..., f(a=...)) is not read
                kwarg = k + 1 < len(toks) and toks[k + 1] == ("o", "=")
                if tok in self.namespaces and toks[k + 1:k + 2] != [("o", ".")] and self.built_ns(tok):
                    fr.cur.append(_Built([tok]))  # ns['x'], {% set y = ns %}, m(ns): its attributes are not followed
                else:
                    fr.cur.append((None if kwarg else self.value(tok)) or (tok if tok in _JINJA_WORDS else [tok]))
            elif tok in ("|", ".") and operand:
                after = tok
            elif tok == "(":
                post = (pending[0], fr.cur.pop(), pending[1]) if pending else ("call", fr.cur.pop(), "") if operand else (
                    "paren", None, "")
                pending = None
                stack.append(_Frame(post))
            elif tok == "[":
                tgt = fr.cur.pop() if operand else None
                stack.append(_Frame(("sub", tgt, "") if operand else ("list", None, ""), [] if type(tgt) is _Lit else None))
            elif tok == "{":
                stack.append(_Frame(("dict", None, "")))
            elif tok in (")", "]", "}") and len(stack) > 1:
                if fr.toks:
                    fr.toks.pop()
                stack.pop()
                stack[-1].cur.append(_close(fr, self))
            elif tok == "," and len(stack) > 1:
                fr.end_elem(self, comma=True)
            else:
                fr.cur.append(tok)
            prev = kind
        if pending:
            _apply(stack[-1], pending, self)
        while len(stack) > 1:  # brackets left open at the end
            fr = stack.pop()
            stack[-1].cur.append(_close(fr, self))
        top = stack[0]
        if top.cur and top.cur[-1] in ("-", "+"):  # whitespace control: -%}
            top.cur.pop()
        top.end_elem(self)
        return top.elems

    # Statements.

    def block(self, b: _Block):
        """Reads a block, sets what it assigns, and yields its code; then
        the body of each macro it calls, as Jinja runs it there."""
        got, self.calls = {}, {}
        for elems, code in self.readings(b):
            yield code
            if b.target is not None and b.assign and not self.collapsed:
                for name, v in _assigned(b.target, elems, b.with_):
                    got.setdefault(name, []).append(v)
        if b.target is not None and not b.assign:
            for name in b.target.split(","):
                self.set(name, (b.text,) if b.text else None)
        if self.collapsed and b.target is not None:
            got = {name: [_Built([name])] for name in b.target.split(",")}
        for name, vals in got.items():
            for ns in [v for v in vals if type(v) is _NS]:  # set ns = namespace(a=...)
                self.namespaces.add(name)
                for attr, v in ns.attrs.items():
                    self.set(name + "." + attr, _union([v]))
            self.set(name, _union(v for v in vals if type(v) in (_Lit, _Built)))
            root, _, attr = name.partition(".")
            if attr and root not in self.namespaces:
                # y.x where y is a namespace under another name (an alias, a
                # macro parameter): any namespace of the template may be it.
                for ns in self.namespaces:
                    self.set(ns + "." + attr, _union([*(self.env.get(ns + "." + attr) or ()),
                                                      *(self.env.get(name) or ())]))
        calls, self.calls = self.calls, {}
        for name, args in calls.items():
            yield from self.call(self.macros[name], args)

    def call(self, m: "_Macro", args: dict):
        """The body of macro m read with each parameter holding the literals
        its arguments gave it in the readings of the call (args), and the
        values of its default where a call gave it none, read there as Jinja
        reads it (a name, a special token); a {% set %} in it lasts only to
        its end, a namespace attribute past it."""
        self.active.add(m.name)
        m.read = True
        saved = self.enter()
        for p in m.params:
            vals = args.get(p, [_DEFAULT])
            if _DEFAULT in vals:
                vals = [v for v in vals if v is not _DEFAULT]
                if p in m.defaults:
                    b = _Block(m.defaults[p], 0, "")
                    b.read = True
                    first = len(vals)
                    for elems, code in self.readings(b):
                        yield code
                        vals.append(elems[0] if len(elems) == 1 and type(elems[0]) in (_Lit, _Built) else None)
                    if self.collapsed:
                        vals[first:] = [_Built([p])]
            self.set(p, _union(vals))
        for p in ("caller", "varargs", "kwargs"):
            self.set(p, None)
        yield from self.nodes(m.body)
        self.leave(saved)
        self.active.discard(m.name)

    def enter(self):
        """Starts a scope, one level deeper (past MAX_TEMPLATE_DEPTH, with
        macros read inside others, the file fails closed)."""
        self.depth += 1
        if self.depth > MAX_TEMPLATE_DEPTH:
            raise TemplateTooLong
        return self.begin()

    def leave(self, saved) -> None:
        """Ends a scope: undone, but for its namespace attributes."""
        self.depth -= 1
        self.keep(self.undo(saved))

    def items(self, b: _Block):
        """The items of a {% for %} over a literal list, tuple, string or
        dict, or a list of tuples or ints (B565), as each reading of its block
        gives them: the first reading's in order, repeats kept, then any other
        reading's new ones; None when the list is not literal, with the
        _Built it is when it is one. Sets self.targets and self.target_items
        and yields the code of each reading."""
        toks = [t for t in b.toks if t[1] not in ("-", "+")]
        end = next((k for k, t in enumerate(toks) if t == ("n", "in")), len(toks))
        self.targets = [t[1] for t in toks[1:end] if t[0] == "n"]
        items, known, built = [], True, None
        for elems, code in self.readings(b):
            yield code
            pieces = elems[0] if len(elems) == 1 and type(elems[0]) is list else elems
            i = next((k for k, p in enumerate(pieces) if type(p) is str and p == "in"), -1)
            j = next((k for k in range(i + 1, len(pieces)) if type(pieces[k]) is str and pieces[k] in ("if", "recursive")),
                     len(pieces))
            it = pieces[i + 1:j] if i >= 0 else []
            if len(it) > 1:  # for a in x ~ y
                it = _settle(it, self)[0]
            v = it[0] if len(it) == 1 else None
            seq = v.rows if type(v) is _Built else None
            if type(v) is _Lit:
                v = v.v.seq() if type(v.v) is _Dict else v.v
                if type(v) is _Cut:
                    v = v.head if not v.tail else tuple(range(v.n))  # past the bound: fails closed below
                seq = v if type(v) in (str, tuple) and "\x00" not in v else None
            if seq is None:
                known = False
                if v is not None and _built(v, self):
                    built = v if type(v) is _Built else _Built(v)
            elif not items:
                items = list(seq)
            else:
                items += [x for x in seq if x not in items]
        if len(items) > MAX_TEMPLATE_VALUES:
            raise TemplateTooLong
        self.target_items = (items if known and self.targets else None, built)

    def nodes(self, nodes: list):
        for kw, b, parts in nodes:
            if kw == "":
                yield from self.block(b)
            elif kw == "if":
                yield from self.branches(b, parts)
            elif kw == "for":
                yield from self.loop(b, parts)
            elif kw == "macro":
                yield from self.macro(b, parts[0])
            else:  # with, call: a scope
                saved = self.enter()
                yield from self.block(b)
                yield from self.nodes(parts[0])
                self.leave(saved)

    def branches(self, b: _Block, parts: list):
        """{% if %}, {% elif %} and {% else %}: each part read from the same
        values; after it, a name any part set holds what each part left it,
        and what it held before when no {% else %} part is there."""
        yield from self.block(b)
        ends = []
        for part in parts:
            saved = self.enter()
            yield from self.nodes(part)
            self.depth -= 1
            ends.append(self.undo(saved))
        has_else = len(parts) > 1 and not (parts[-1] and parts[-1][0][0] == "" and parts[-1][0][1].kw == "elif")
        got = {}  # name -> what each part that set it left it
        for e in ends:
            for name, v in e.items():
                got.setdefault(name, []).append(v)
        for name, vals in got.items():
            if len(vals) < len(ends) or not has_else:  # a part, or no part, left it as it was
                vals.append(self.env.get(name))
            self.set(name, _union(v for t in vals if t for v in t))

    def loop(self, b: _Block, parts: list):
        """{% for %}: over a literal list, its body once per item in order,
        each from the values before the loop, with the namespace attributes
        each sets kept for the next (B565); else its body once with the
        targets unknown (or the _Built the list is), a namespace attribute
        holding what it held before and after, and a _Built too when the
        body builds it from its own value with a contributing one, as a loop
        of unknown length grows it with each item. The {% else %} part runs
        when the list is empty or not known."""
        yield from self.items(b)
        items, built = self.target_items
        targets = self.targets
        body, other = parts[0], parts[1] if len(parts) > 1 else []
        if items is None:
            saved = self.enter()
            for t in targets:
                self.set(t, (built,) if built is not None else None)
            outer, self.reads = self.reads, set()
            yield from self.nodes(body)
            inner, self.reads = self.reads, outer | self.reads
            self.depth -= 1
            changed = self.undo(saved)
            carried = any("." in name and name in inner for name in changed)
            for name, v in changed.items():
                if "." in name:
                    before = self.env.get(name) or ()
                    vals = [*before, *(v or ())]
                    if carried and any(_contributes(x, self) for x in v or ()) and \
                            len(_union(vals) or ()) > len(_union(before) or ()):
                        vals.append(_Built([name]))
                    self.set(name, _union(vals))
            if other:
                saved = self.enter()
                yield from self.nodes(other)
                self.leave(saved)
            return
        for n, item in enumerate(items):
            if n:
                self.charge(b)
            saved = self.enter()
            if len(targets) == 1:
                self.set(targets[0], _union([_lit(item)]))
            else:  # for a, b in [('x', 'y')]: each item unpacked, as Jinja unpacks it
                part = item if type(item) in (str, tuple) and len(item) == len(targets) else None
                for k, t in enumerate(targets):
                    self.set(t, _union([_lit(part[k])]) if part else None)
            yield from self.nodes(body)
            self.leave(saved)
        if not items:
            saved = self.enter()
            yield from self.nodes(other)
            self.leave(saved)

    def macro(self, b: _Block, body: list):
        """{% macro name(params) %}: its parameters and the literal default
        of each. The body is read where the macro is called (call), and
        once at the end if it never is (finish)."""
        toks = [t for t in b.toks if t[1] not in ("-", "+")]
        if len(toks) < 2 or toks[1][0] != "n":
            yield from self.nodes(body)
            return
        m = _Macro(toks[1][1], body)
        m.text = b.text
        depth, start = 0, 0
        for k in range(3, len(toks)):
            kind, tok = toks[k]
            if kind == "o" and depth == 0 and tok in (",", ")") and start:
                m.defaults[m.params[-1]], start = toks[start:k], 0
            if kind == "o" and tok in "([{":
                depth += 1
            elif kind == "o" and tok in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif kind == "n" and depth == 0 and toks[k - 1] in (("o", "("), ("o", ",")):
                m.params.append(tok)
                if k + 1 < len(toks) and toks[k + 1] == ("o", "="):
                    start = k + 2
        self.macros[m.name] = m

    def finish(self):
        """Reads the body of each macro no block called, with its
        parameters at their defaults."""
        for m in list(self.macros.values()):
            if not m.read:
                yield from self.call(m, {})


_DEFAULT = object()  # a macro call that leaves a parameter to its default


class _Macro:
    """A {% macro %}: its name, parameters, the tokens of each default,
    its body, whether it has been read, and the literal its body is when it
    is text (B565: what a call renders)."""
    __slots__ = ("name", "params", "defaults", "body", "read", "text")

    def __init__(self, name, body):
        self.name, self.params, self.defaults, self.body, self.read, self.text = name, [], {}, body, False, None


def jinja_blocks(text: str, budget: list, reader: "_Reader | None" = None):
    """The code of each reading of each {{ }} and {% %} block of a template
    with names built from parts written out: literal-only expressions folded
    to one literal, a name replaced by each literal value it may hold
    (_Reader, B565), and x|attr('n') and x['n'] written x.n. Comments are
    skipped and an unclosed block runs to the end. Each token takes one from
    budget, and so does every token of a block read again; TemplateTooLong
    is raised when none is left, or past MAX_TEMPLATE_VALUES or
    MAX_TEMPLATE_DEPTH."""
    reader = reader or _Reader(budget)
    yield from reader.nodes(_jinja_tree(_jinja_lex(text, budget)))
    yield from reader.finish()


def template_escape(text, budget: list | None = None, tokens: "dict | None" = None) -> str:
    """The first Jinja sandbox escape in a chat template (bytes, or text), or
    "": a listed name as written, or in the template's code once names built
    from parts are written out (B330, B376); TEMPLATE_UNREAD when the code
    runs past budget (template_budget, shared by the templates of one file),
    and TEMPLATE_UNSURE when it holds no escape but builds an attribute name
    the reader cannot compute. tokens maps each special token the
    renderer passes in to the values it may hold (template_tokens); None
    when they are not known, and then each is a name the reader does not
    compute. GGUF metadata, tokenizer JSON, .jinja files and safetensors
    metadata share it."""
    if not isinstance(text, str):  # UTF-8, as GGUF strings and .jinja files are: a name may be é
        text = bytes(text).decode("utf-8", "replace")
    esc = TEMPLATE_ESCAPE.search(text)
    if not esc:
        budget = budget or template_budget()
        reader = _Reader(budget, tokens)
        try:
            esc = next(filter(None, map(TEMPLATE_ESCAPE.search, jinja_blocks(text, budget, reader))), None)
        except TemplateTooLong:
            return TEMPLATE_UNREAD
        if not esc and reader.unsure:
            return TEMPLATE_UNSURE
    return esc.group() if esc else ""


def gguf_metadata(data) -> "tuple[dict, int, dict, str]":
    """The metadata of a GGUF v2 or v3 file, little- or big-endian, as
    llama.cpp and gguf-py read it: each key's value, a string as the
    (start, end) of its bytes, an array of strings as ("strings", offset,
    count), an integer as itself and anything else (a key given twice) as
    None; where reading stopped, or -1 when it read every key (or the file
    is no GGUF v2 or v3); where the string of each key with chat_template
    in it ends, by where that key's "chat_template" starts; and the byte
    order. Reading stops past GGUF_MAX_STRINGS keys, strings and arrays, and
    at the first entry that does not parse."""
    out, ends, size, strings = {}, {}, len(data), GGUF_MAX_STRINGS
    if size < 24 or bytes(data[:4]) != b"GGUF":
        return out, -1, ends, "<"
    order = next((o for o in "<>" if struct.unpack_from(o + "I", data, 4)[0] in (2, 3)), "")
    if not order:
        return out, -1, ends, "<"
    endian = "little" if order == "<" else "big"

    def string(pos):
        if pos + 8 > size or (end := pos + 8 + struct.unpack_from(order + "Q", data, pos)[0]) > size:
            raise ValueError("string")
        return pos + 8, end

    def values(pos, t, count):
        """Past count values of type t at pos, an array of arrays too."""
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
            key = bytes(data[ks:pos]).decode("utf-8", "surrogateescape")
            if pos + 4 > size:
                raise ValueError("type")
            t, pos = struct.unpack_from(order + "I", data, pos)[0], pos + 4
            if t == GGUF_STRING:
                v = string(pos)
                pos = v[1]
                if "chat_template" in key:
                    kb = key.encode("utf-8", "surrogateescape")
                    ends[ks + kb.index(b"chat_template")] = pos
            elif t in GGUF_SCALARS:
                n, signed = GGUF_SCALARS[t]
                if pos + n > size:
                    raise ValueError("scalar")
                v = int.from_bytes(data[pos:pos + n], endian, signed=signed) if signed is not None else None
                pos += n
            elif t == GGUF_ARRAY and pos + 12 <= size:
                et, count = struct.unpack_from(order + "IQ", data, pos)
                v = ("strings", pos + 12, count) if et == GGUF_STRING else None
                pos = values(pos + 12, et, count)
            else:
                raise ValueError("type")
            out[key] = None if key in out else v
    except (ValueError, OverflowError):
        return out, entry, ends, order
    return out, -1, ends, order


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


def _json_value_end(data, m, left: list) -> int:
    """Where the JSON value of key m ("chat_template") ends: a string, or a
    list or object, read to its close outside strings; -1 when m is not a
    key. A value not closed within MAX_TEMPLATE bytes of m, or past the
    strings and brackets left[0] still allows, ends past it."""
    k = _JSON_KEY.match(data, m.end())
    if not k or m.start() == 0 or data[m.start() - 1:m.start()] != b'"':
        return -1
    v, cap = k.end(), min(len(data), m.start() + MAX_TEMPLATE + 1)
    if data[v:v + 1] == b'"':
        s = _JSON_STRING.match(data, v, cap)
        return s.end() if s else m.start() + MAX_TEMPLATE + 1
    if data[v:v + 1] not in (b"[", b"{"):
        return -1
    depth = 0
    for t in _JSON_PART.finditer(data, v, cap):
        left[0] -= 1
        if left[0] < 0:
            break
        depth += {b"[": 1, b"{": 1, b"]": -1, b"}": -1}.get(t.group(), 0)
        if depth == 0:
            return t.end()
    return m.start() + MAX_TEMPLATE + 1


def raw_template_escape(data, json_text: bool = False, ends: dict | None = None, tokens: "dict | None" = None) -> str:
    r"""The template check over raw bytes: each "chat_template" (a GGUF
    metadata key, or a JSON key too large to decode, its characters as
    written or as \u escapes) read to the end of its value (a GGUF key in
    ends, which maps where its "chat_template" starts to where its string
    ends, or a JSON value), or TEMPLATE_WINDOW bytes where that end is not
    known. In JSON text the escapes (\" \\ \u005f) are decoded first, as the
    loader decodes the string. Spans that overlap are read as one, so a key
    repeated every few bytes costs one read of the bytes, not one per key; a
    value longer than MAX_TEMPLATE is read to that bound and fails closed
    (TEMPLATE_TOO_LONG). The spans share one token budget and the special
    tokens (template_escape)."""
    find = CHAT_TEMPLATE_JSON if json_text and data.find(b"\\u00") >= 0 else CHAT_TEMPLATE
    key, budget, unsure = len("chat_template") * (6 if json_text else 1), template_budget(), ""
    left, inside = [MAX_TEMPLATE_TOKENS], -1

    def span_end(m):
        # A key inside a value already read to its end is nested in it and
        # ends before it, so no key's value is walked twice. Bytes past a
        # value that ends where it is known are not read: past a GGUF string
        # come tensor data, whose bytes read as code would fail closed.
        nonlocal unsure, inside
        if m.start() < inside:
            end = inside
        elif (end := _json_value_end(data, m, left) if json_text else (ends or {}).get(m.start(), -1)) >= 0:
            inside = end
        else:
            return m.start() + TEMPLATE_WINDOW
        if end - m.start() > MAX_TEMPLATE:
            unsure, end = unsure or TEMPLATE_TOO_LONG, m.start() + MAX_TEMPLATE
        return end

    m = find.search(data)
    while m:
        start, end = m.start(), span_end(m)
        while (m := find.search(data, m.end(), end + key - 1)) and end - start < MAX_TEMPLATE:
            end = max(end, span_end(m))
        span = bytes(data[start:end])
        esc = template_escape(span.decode("unicode-escape", "replace") if json_text else span, budget, tokens)
        if esc in TEMPLATE_NOT_READ:  # a later span may hold an escape
            unsure = unsure or esc
        elif esc:
            return esc
        m = m or find.search(data, end)
    return unsure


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
        data = bytes(data).decode(encoding, "replace").encode("utf-8", "replace")

    def add(sev: str, msg: str, evidence: str = ""):
        f = {"detection_id": "CG-SC-001", "severity": sev, "location": location, "message": msg + where}
        if evidence:
            f["evidence"] = evidence[:120]
        if member:
            f["attributes"] = {"member": member}
        out.append(f)

    if low.endswith(".json") and names_class(data) or is_hdf5(len(data), lambda n: data[n:n + 8]):
        if lambda_layer(data):
            add("critical", "Keras model contains a Lambda layer: arbitrary code execution when loaded", "Lambda")
    elif head[:4] == b"GGUF":
        meta, unread, ends, order = gguf_metadata(data)
        esc = raw_template_escape(data, ends=ends, tokens=template_tokens([gguf_tokens(data, meta, order)]))
        if (not esc or esc in TEMPLATE_NOT_READ) and unread >= 0 and CHAT_TEMPLATE.search(data, unread):
            esc = TEMPLATE_AFTER_STRINGS
        if esc:
            add(*(("high", "GGUF chat template " + esc, "") if esc in TEMPLATE_NOT_READ else
                  ("critical", "GGUF chat template " + TEMPLATE_ESCAPED, esc)))
    elif low.endswith(".onnx"):
        for m in ONNX_LOCATION.finditer(data):
            n = m.group(1)[0]
            val = bytes(data[m.end(): m.end() + n]).decode("utf-8", "replace")
            norm = val.replace("\\", "/")
            if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm) or ".." in norm.split("/"):
                add("high", "ONNX external data points outside the model directory (arbitrary file read)", val)
                break
    elif low.endswith(TF_GRAPH_EXTENSIONS):
        # Keras keeps a SavedModel's layers as JSON in keras_metadata.pb, and
        # before TensorFlow 2.5 in saved_model.pb.
        if lambda_layer(data):
            add("critical", "Keras model contains a Lambda layer: arbitrary code execution when loaded", "Lambda")
        # The operation's name is searched as text, anywhere in the file: a
        # protobuf length can be written in more than one way, so a match on
        # the field's bytes would miss a graph the loader reads the same.
        if data.find(b"WriteFile") >= 0:
            add("high", "TensorFlow graph holds a WriteFile operation: running the model writes a file "
                        "the publisher chose", "WriteFile")
        elif data.find(b"ReadFile") >= 0:
            add("medium", "TensorFlow graph holds a ReadFile operation: running the model reads a file "
                          "the publisher chose", "ReadFile")
    # A tokenizer config's chat_template is rendered like GGUF metadata. Up to
    # MAX_TEMPLATE the JSON is decoded when it holds the key or any \u
    # escape (the key may be escaped); past it the text is searched raw, as
    # GGUF is, in one pass.
    if low.endswith(".json"):
        if len(data) > MAX_TEMPLATE:
            found = [("", raw_template_escape(data, json_text=True))]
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
        for tname, esc in sorted((f for f in found if f[1]), key=lambda f: f[1] in TEMPLATE_NOT_READ)[:1]:
            add(*(("high", f"tokenizer chat template {tname}{esc}", "") if esc in TEMPLATE_NOT_READ else
                  ("critical", f"tokenizer chat template {tname}{TEMPLATE_ESCAPED}", esc)))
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
               raw: bool = False) -> list[dict]:
    """Scan one blob: a file, an archive member or a decompressed stream. raw
    says that its reader copies it and does not unpickle it, so that only an
    import by known names is worth a report."""
    if not data:
        return []
    head = data[:8]
    out = []
    if depth:  # A member or a decompressed stream; a file on disk is checked by scan_file
        out += safetensors_findings(location, io.BytesIO(data), len(data), data[:HEAD_BYTES], member, name)
        out += structural(location, name, data, member)
    kind = unread_archive(head)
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
        return out + findings_for(location, data, strict=core_ext(name), member=member, named_only=raw, depth=depth)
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


def scan_zip(location: str, name: str, z: zipfile.ZipFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    infos = z.infolist()
    if len(infos) > MAX_MEMBERS:
        out.append(not_scanned(location, f"archive has {len(infos)} members; only the first {MAX_MEMBERS} were scanned", member))
    slip = next((i.filename for i in infos[:MAX_MEMBERS] if leaves_directory(i.filename)), None)
    if slip is not None:
        out.append(traversal(location, slip, member))
    tensors = raw_tensors([i.filename for i in infos])
    for info in infos[:MAX_MEMBERS]:
        if info.is_dir():
            continue
        inner = f"{member}/{info.filename}" if member else info.filename
        if info.flag_bits & 0x1:
            out.append(not_scanned(location, "archive member is encrypted", inner))
            continue
        if info.file_size > MAX_DECOMPRESSED:
            try:
                with z.open(info) as f:
                    head = f.read(HEAD_BYTES)
                    out += safetensors_findings(location, f, info.file_size, head, inner, info.filename)
            except Exception:
                head = b"\x80\x05"  # unreadable: assume the worst
            if could_hold_code(info.filename, head):
                out.append(not_scanned(location, f"archive member larger than {MAX_DECOMPRESSED} bytes", inner))
            continue
        try:
            data = z.read(info)
        except Exception as exc:  # CRC mismatch, bad compression, unsupported method
            out.append(not_scanned(location, f"archive member could not be read ({type(exc).__name__})", inner))
            continue
        out += scan_bytes(location, info.filename, data, legacy or model_ext(info.filename), depth + 1, inner,
                          raw=info.filename in tensors)
    return out + shipped_in_archive(location, [i.filename for i in infos[:MAX_MEMBERS] if not i.is_dir()], member, out)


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
            out += scan_bytes(location, info.name, f.read(), legacy or model_ext(info.name), depth + 1, inner)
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
           "message": SAFETENSORS_MESSAGES[severity] + (f" (in {member})" if member else "")}
    if member:
        rec["attributes"] = {"member": member}
    return [rec]


def chat_template_file(path: str) -> bool:
    """Whether a .jinja file is a chat template (B329): transformers writes
    chat_template.jinja and additional_chat_templates/*.jinja, and a .jinja
    next to tokenizer files or weights is one too."""
    low = path.lower()
    if not low.endswith(".jinja"):
        return False
    d = os.path.dirname(path)
    if os.path.basename(low) == "chat_template.jinja" or os.path.basename(d) == "additional_chat_templates":
        return True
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
    legacy_ok = model_ext(path)
    try:
        with open(path, "rb") as f:
            head = f.read(512)
            out = safetensors_findings(path, f, st.st_size, head)
            # Whatever else its first bytes look like: a loader that skips
            # what it does not know reads the file all the same.
            structured = head[:4] == b"GGUF" or path.lower().endswith((".onnx", ".json") + TF_GRAPH_EXTENSIONS) or is_hdf5(
                st.st_size, lambda n: (f.seek(n), f.read(8))[1])
            if structured:
                # Any size: a Keras config padded past a cap would otherwise
                # be skipped. Large JSON without "class_name" (tokenizers)
                # costs two literal searches ("class_name", "chat_template"),
                # each about half a second per GiB.
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:  # mapped, not read: any size
                    out += structural(path, path, m)
            return out + scan_open_file(path, f, head, st.st_size, legacy_ok, structured)
    except OSError as exc:
        return [not_scanned(path, f"could not be read ({exc.strerror or type(exc).__name__})")]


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
    kind = unread_archive(head)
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
    if chat_template_file(path):
        if size > MAX_TEMPLATE:
            return [not_scanned(path, f"chat template larger than the {MAX_TEMPLATE}-byte limit")]
        f.seek(0)
        esc = template_escape(f.read(), tokens=template_tokens(sibling_tokens(path)))
        if esc == TEMPLATE_UNREAD:
            return [not_scanned(path, "chat template " + TEMPLATE_UNREAD)]
        if esc == TEMPLATE_UNSURE:
            return [{"detection_id": "CG-SC-001", "severity": "high", "location": path,
                     "message": "chat template file " + TEMPLATE_UNSURE}]
        return [{"detection_id": "CG-SC-001", "severity": "critical", "location": path, "evidence": esc[:120],
                 "message": "chat template file " + TEMPLATE_ESCAPED}] if esc else []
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


def shipped_in_archive(location: str, names: list[str], member: str, found: list[dict]) -> list[dict]:
    """Findings for the pickles in an archive (found holds what was found in
    it) whose modules lie in the same archive, its files being names. member
    is the archive's own place in the file at location."""
    pickles = [f for f in found if f["detection_id"] == "CG-SC-009"]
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
