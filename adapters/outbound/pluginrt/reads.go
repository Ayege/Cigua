package pluginrt

import (
	"path/filepath"

	"github.com/ayege/cigua/core/domain"
)

// PickleReads are the files the reference pickle scanner
// (plugins/pickle-scanner) reads, as that scanner's own sniffing decides
// them (scanner.py's scan_file and scan_open_file), which this list copies
// by hand: plugins/pickle-scanner/test_scanner.py and the test of this
// package judge the same table of sample files (plugins/pickle-scanner/testdata/reads.json), so a
// change to one that the other does not follow fails a test. The scanner
// opens a file by its name for the structural formats, and by what it holds
// for every name (an archive, a stream, a NumPy array, HDF5, GGUF,
// safetensors, a pickle header); a pickle that starts with any other opcode
// is read only under the names of its EXTENSIONS. One check is not copied:
// a zip with bytes before it, which the scanner opens under those names only
// (it looks for the end of the archive), is listed as not read. The formats of
// catalog/model-formats.yaml that none of these reads (Core ML, TensorFlow
// Lite, ...) are the ones a scan reports as not read. The list is copied, so
// that a caller cannot change it.
func PickleReads() []domain.ReadClaim {
	return []domain.ReadClaim{
		{Extensions: []string{".safetensors", ".onnx", ".pb", ".pbtxt"}},
		{Extensions: []string{".pkl", ".pickle", ".joblib", ".dill", ".pt", ".pth", ".ckpt", ".bin", ".weights", ".npy", ".npz"},
			Content: []string{domain.ContentPickle, domain.ContentArchive, domain.ContentNumpy}},
		{Extensions: []string{".h5", ".hdf5", ".keras"}, Content: []string{domain.ContentHDF5, domain.ContentArchive}},
		{Extensions: []string{".gguf"}, Content: []string{domain.ContentGGUF}},
		{Content: []string{domain.ContentPickleHeader, domain.ContentArchive, domain.ContentNumpy, domain.ContentHDF5, domain.ContentGGUF, domain.ContentSafetensors}},
	}
}

// reads are the files the plugin reads: what its file states, or, for a
// command that is the reference pickle scanner, what that scanner ships.
func (s PluginSpec) reads() []domain.ReadClaim {
	if len(s.Reads) > 0 || s.Kind != KindScanner {
		return s.Reads
	}
	if len(s.Command) > 0 && filepath.Base(s.Command[0]) == PickleScannerBin {
		return PickleReads()
	}
	return nil
}
