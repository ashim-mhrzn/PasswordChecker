import subprocess
import sys

def run_scan():
    print("=== Dependency Scan Started ===\n")

    # Step 1: Ensure pip-audit is installed
    try:
        import pip_audit
    except ImportError:
        print("[INFO] pip-audit not found. Installing...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pip-audit"])

    # Step 2: Run pip-audit
    print("\n[INFO] Running pip-audit...\n")
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip_audit"],
            capture_output=True,
            text=True
        )
        print(result.stdout)
        if result.stderr:
            print("[ERRORS]", result.stderr)
    except Exception as e:
        print(f"[ERROR] Failed to run pip-audit: {e}")

    print("\n=== Dependency Scan Finished ===")

if __name__ == "__main__":
    run_scan()
