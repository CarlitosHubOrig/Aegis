
import os
import sys
import json
import hashlib
import subprocess

from pathlib import Path


class FileVerifier:

    def calculate_hash(self, path):

        with open(path, "rb") as file:

            return hashlib.file_digest(

                file,

                "sha256"

            ).hexdigest()

    def verify_signature(self, path):

        windows = Path(
            os.getenv("SystemRoot", r"C:\Windows")
        )

        powershell = (

            windows

            / "System32"

            / "WindowsPowerShell"

            / "v1.0"

            / "powershell.exe"
        )

        script = """
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

        $ErrorActionPreference = 'Stop'

        $sig = Get-AuthenticodeSignature `
            -LiteralPath $env:ATLAS_VERIFY_PATH

        $publisher = $null

        if ($sig.SignerCertificate) {

            $publisher = $sig.SignerCertificate.Subject
        }

        [PSCustomObject]@{

            Status = [string]$sig.Status

            Publisher = $publisher

            SignatureType = [string]$sig.SignatureType

        } | ConvertTo-Json -Compress
        """

        environment = os.environ.copy()

        environment["ATLAS_VERIFY_PATH"] = str(path)

        result = subprocess.run(

            [

                str(powershell),

                "-NoLogo",

                "-NoProfile",

                "-NonInteractive",

                "-Command",

                script
            ],

            env=environment,

            capture_output=True,

            text=True,

            encoding="utf-8",

            errors="replace",

            timeout=25,

            creationflags=subprocess.CREATE_NO_WINDOW
        )

        if result.returncode != 0:

            raise RuntimeError(
                result.stderr.strip()
                or "No se pudo verificar la firma."
            )

        return json.loads(result.stdout)

    def analyze(self, file_path):

        path = Path(file_path)

        result = {

            "file": path.name,

            "path": str(path),

            "sha256": None,

            "signature": "No comprobada",

            "publisher": "Desconocido",

            "signature_type": "Desconocido",

            "error": None
        }

        try:

            if not path.is_file():

                result["error"] = (
                    "El archivo no existe o no es accesible."
                )

                return result

            initial = path.stat()

            result["sha256"] = (
                self.calculate_hash(path)
            )

            signature = self.verify_signature(path)

            result["signature"] = signature.get(
                "Status",
                "Desconocido"
            )

            result["publisher"] = (

                signature.get("Publisher")

                or "No disponible"
            )

            result["signature_type"] = (

                signature.get("SignatureType")

                or "No disponible"
            )

            final = path.stat()

            if (

                initial.st_size != final.st_size

                or initial.st_mtime_ns != final.st_mtime_ns
            ):

                result["signature"] = "No concluyente"

                result["sha256"] = None

                result["error"] = (

                    "El archivo cambió durante el análisis."
                )

        except (
            OSError,
            RuntimeError,
            subprocess.TimeoutExpired,
            json.JSONDecodeError
        ) as error:

            result["error"] = str(error)

        return result


if __name__ == "__main__":

    if len(sys.argv) != 2:

        print("Indica la ruta de un archivo.")

        sys.exit(1)

    verifier = FileVerifier()

    result = verifier.analyze(
        sys.argv[1]
    )

    print(
        json.dumps(
            result,
            indent=4,
            ensure_ascii=True
        )
    )
