
import os
import json
import subprocess

from pathlib import Path


class ProtectionCheck:

    def query_windows(self):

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

        $result = @{

            Defender = $null

            Firewall = $null

            Threats = $null
        }

        try {

            $mp = Get-MpComputerStatus

            $result.Defender = @{

                Mode = [string]$mp.AMRunningMode

                Antivirus = $mp.AntivirusEnabled

                RealTime = $mp.RealTimeProtectionEnabled

                Outdated = $mp.DefenderSignaturesOutOfDate
            }

        } catch {}

        try {

            $result.Firewall = @(

                Get-NetFirewallProfile -PolicyStore ActiveStore |

                ForEach-Object {

                    @{

                        Name = [string]$_.Name

                        Enabled = [string]$_.Enabled
                    }
                }
            )

        } catch {}

        try {

            $result.Threats = @(

                Get-MpThreat |

                Where-Object {
                    $_.IsActive -eq $true
                } |

                Select-Object ThreatID, ThreatName
            )

        } catch {}

        $result | ConvertTo-Json -Depth 5 -Compress
        """

        result = subprocess.run(

            [

                str(powershell),

                "-NoLogo",

                "-NoProfile",

                "-NonInteractive",

                "-Command",

                script
            ],

            capture_output=True,

            text=True,

            encoding="utf-8",

            errors="replace",

            timeout=45,

            creationflags=subprocess.CREATE_NO_WINDOW
        )

        if result.returncode != 0:

            raise RuntimeError(

                result.stderr.strip()

                or "Consulta no disponible."
            )

        return json.loads(
            result.stdout
        )

    def item(self, identity, title, state, message):

        return {

            "id": identity,

            "title": title,

            "state": state,

            "message": message
        }

    def scan(self):

        checks = []

        try:

            data = self.query_windows()

        except Exception:

            data = {}

        defender = data.get("Defender")

        defender_active = False

        # ANTIVIRUS

        if defender is None:

            checks.append(self.item(

                "antivirus",

                "Protección antivirus",

                "Desconocido",

                "Aegis no pudo comprobar el estado "
                "del antivirus. Consulta Seguridad de Windows."
            ))

        elif (

            defender.get("Mode") == "Normal"

            and defender.get("Antivirus") is True

            and defender.get("RealTime") is True
        ):

            defender_active = True

            checks.append(self.item(

                "antivirus",

                "Protección antivirus",

                "Correcto",

                "Microsoft Defender informa que la "
                "protección en tiempo real está activada."
            ))

        else:

            checks.append(self.item(

                "antivirus",

                "Protección antivirus",

                "Revisar",

                "Defender no confirma protección activa. "
                "Comprueba qué antivirus protege tu equipo. "
                "Es posible que utilices otro antivirus."
            ))

        # ACTUALIZACIONES DEL ANTIVIRUS

        if not defender_active:

            checks.append(self.item(

                "updates",

                "Actualización del antivirus",

                "Desconocido",

                "No se pudo confirmar el estado "
                "del antivirus principal."
            ))

        elif defender.get("Outdated") is True:

            checks.append(self.item(

                "updates",

                "Actualización del antivirus",

                "Revisar",

                "Las definiciones de amenazas de Defender "
                "requieren actualización."
            ))

        elif defender.get("Outdated") is False:

            checks.append(self.item(

                "updates",

                "Actualización del antivirus",

                "Correcto",

                "Defender informa que sus definiciones "
                "de amenazas están actualizadas."
            ))

        else:

            checks.append(self.item(

                "updates",

                "Actualización del antivirus",

                "Desconocido",

                "No fue posible consultar las actualizaciones."
            ))

        # FIREWALL

        firewall = data.get("Firewall")

        profiles = {

            "Domain": "Dominio",

            "Private": "Red privada",

            "Public": "Red pública"
        }

        if not firewall:

            checks.append(self.item(

                "firewall",

                "Firewall de Windows",

                "Desconocido",

                "No se pudo consultar el firewall."
            ))

        else:

            disabled = [

                profiles.get(item["Name"], item["Name"])

                for item in firewall

                if item["Enabled"].lower() == "false"
            ]

            enabled = {

                item["Name"]

                for item in firewall

                if item["Enabled"].lower() == "true"
            }

            if disabled:

                checks.append(self.item(

                    "firewall",

                    "Firewall de Windows",

                    "Revisar",

                    "Hay perfiles del firewall desactivados: "

                    + ", ".join(disabled)

                    + ". Revisa esta configuración "
                    "en Seguridad de Windows."
                ))

            elif set(profiles).issubset(enabled):

                checks.append(self.item(

                    "firewall",

                    "Firewall de Windows",

                    "Correcto",

                    "Los tres perfiles del firewall "
                    "de Windows están habilitados."
                ))

            else:

                checks.append(self.item(

                    "firewall",

                    "Firewall de Windows",

                    "Desconocido",

                    "No se pudo confirmar el estado "
                    "de todos los perfiles."
                ))

        # AMENAZAS REPORTADAS POR DEFENDER

        threats = data.get("Threats")

        if threats:

            names = [

                str(item.get(
                    "ThreatName",
                    "Amenaza sin nombre"
                ))

                for item in threats
            ]

            checks.append(self.item(

                "threats",

                "Amenazas detectadas por Defender",

                "Revisar",

                "Defender informa de amenazas activas: "

                + ", ".join(names)

                + ". Abre Seguridad de Windows "
                "y sigue sus acciones recomendadas."
            ))

        elif threats is None or not defender_active:

            checks.append(self.item(

                "threats",

                "Amenazas detectadas por Defender",

                "Desconocido",

                "No se pudo confirmar el estado "
                "de amenazas activas."
            ))

        else:

            checks.append(self.item(

                "threats",

                "Amenazas detectadas por Defender",

                "Correcto",

                "Defender no informa de amenazas activas "
                "en esta consulta."
            ))

        return checks
