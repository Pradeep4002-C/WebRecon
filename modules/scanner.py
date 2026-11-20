import subprocess


def scan_target(target="127.0.0.1"):

    # Only allow our authorized local target
    if target not in ["127.0.0.1", "localhost"]:
        return {
            "success": False,
            "error": "Only localhost scanning is allowed."
        }

    try:

        result = subprocess.run(
            [
                "nmap",
                "-sV",
                "--version-light",
                "-T4",
                "-p",
                "5000,8000,8443",
                target
            ],
            capture_output=True,
            text=True,
            timeout=45
        )

        return {
            "success": result.returncode == 0,
            "output": result.stdout,
            "error": result.stderr
        }

    except subprocess.TimeoutExpired:

        return {
            "success": False,
            "error": "Nmap scan timed out."
        }

    except FileNotFoundError:

        return {
            "success": False,
            "error": "Nmap is not installed."
        }
