package pluginrt

import (
	"path/filepath"

	"github.com/ayege/cigua/core/domain"
)

// PickleReads are the files the reference pickle scanner
// (plugins/pickle-scanner) reads: the manifest it ships, as that scanner's
// own reader lists them (EXTENSIONS and the structural checks of
// scanner.py). It opens these by name; the others by their first bytes, so
// that a .bin that is neither a pickle nor an archive is not claimed. The
// formats of catalog/model-formats.yaml that are in no claim here (Core ML,
// TensorFlow Lite, ...) are the ones a scan reports as not read. The list is
// copied, so that a caller cannot change it.
func PickleReads() []domain.ReadClaim {
	return []domain.ReadClaim{
		{Extensions: []string{".pkl", ".pickle", ".joblib", ".dill", ".pt", ".pth", ".ckpt", ".safetensors", ".gguf", ".onnx", ".pb", ".pbtxt"}},
		{Extensions: []string{".bin", ".weights"}, Content: []string{domain.ContentPickle, domain.ContentArchive, domain.ContentNumpy}},
		{Extensions: []string{".npy", ".npz"}, Content: []string{domain.ContentPickle, domain.ContentArchive, domain.ContentNumpy}},
		{Extensions: []string{".h5", ".hdf5"}, Content: []string{domain.ContentHDF5, domain.ContentArchive}},
		{Extensions: []string{".keras"}, Content: []string{domain.ContentArchive, domain.ContentHDF5}},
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
