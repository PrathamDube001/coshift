import tempfile
import os
from pathlib import Path
from kimiko.writer import read_text_file, write_atomic_text, FileContent
import codecs

# Test 1: Basic write with metadata
with tempfile.TemporaryDirectory() as tmpdir:
    path = Path(tmpdir) / "test.py"
    original = "x = 1\n"
    path.write_bytes(codecs.BOM_UTF8 + original.encode("utf-8"))
    
    metadata = read_text_file(path)
    print("Metadata:", metadata)
    
    write_atomic_text(path, "x = 2\n", metadata)
    result = path.read_bytes()
    print("Result:", result)
    print("Starts with BOM:", result.startswith(codecs.BOM_UTF8))

# Test 2: Symlink rejection
with tempfile.TemporaryDirectory() as tmpdir:
    target = Path(tmpdir) / "target.py"
    target.write_text("x = 1\n")
    link = Path(tmpdir) / "link.py"
    try:
        link.symlink_to(target)
        print("Symlink created")
        try:
            write_atomic_text(link, "x = 2\n")
            print("ERROR: Should have raised OSError")
        except OSError as e:
            print("Correctly rejected symlink:", e)
            print("Target unchanged:", target.read_text())
    except (OSError, NotImplementedError) as e:
        print("Symlink not supported on this platform:", e)

# Test 3: Failure cleanup
with tempfile.TemporaryDirectory() as tmpdir:
    path = Path(tmpdir) / "test.py"
    path.write_text("x = 1\n")
    metadata = read_text_file(path)
    
    # Mock os.replace to fail
    import kimiko.writer as writer_module
    original_replace = os.replace
    def failing_replace(src, dst):
        raise OSError("replace failed")
    
    os.replace = failing_replace
    try:
        try:
            write_atomic_text(path, "x = 2\n", metadata)
            print("ERROR: Should have raised OSError")
        except OSError as e:
            print("Correctly failed:", e)
        # Check original unchanged
        print("Original unchanged:", path.read_text() == "x = 1\n")
        # Check no temp files left
        temp_files = list(Path(tmpdir).glob("*.kimiko.tmp"))
        print("Temp files left:", len(temp_files))
    finally:
        os.replace = original_replace