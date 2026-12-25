"""The formats one model file may open as, in the words the inventory and the rules share.

A file under a name that says nothing of its format opens as whatever a loader finds in it,
which may be several formats at once. Each rule here reads one of them, marks it, and names
the others it saw, so what one rule read never clears what another has to.
"""

PICKLE = "pickle"
"""Whatever a loader that opens files by content reads from the first byte and that is no zip:
a pickle stream, a tar, an NPY array or a compressed file."""
PYTORCH = "pytorch"
"""A zip that starts at the first byte, as `torch.save` writes one."""
ZIP = "zip"
"""A zip that starts further in, found by its end record."""
KERAS_HDF5 = "keras-hdf5"
"""HDF5 data, at the first byte or behind a userblock."""
GGUF = "gguf"
KERAS = "keras"
"""The config of a `.keras` archive."""
KERAS_MEMBERS = "keras-members"
"""What a `.keras` archive holds beside its config, which a loader may unpickle."""

SHARED_SUFFIXES = (".bin", ".sav", ".p", ".model", ".dat", "")
"""Names that say nothing of the format, which every rule that opens files by content reads."""
