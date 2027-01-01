
import os

from pathlib import Path


class QuickScan:

    def get_program(self):

        windows = Path(
            os.getenv("SystemRoot", r"C:\Windows")
        )

        return str(

            windows

            / "System32"

            / "WindowsPowerShell"

            / "v1.0"

            / "powershell.exe"
        )

    def get_arguments(self):

        script = r"""
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

        $ErrorActionPreference = 'Stop'

        function Get-ScanId {

            param($entry)

            [xml]$xml = $entry.ToXml()

            foreach ($node in $xml.Event.EventData.Data) {

                $name = $node.GetAttribute("Name") -replace '[^a-zA-Z0-9]', ''

                if ($name -ieq "ScanID") {

                    return $node.InnerText
                }
            }

            return $null
        }

        $result = @{

            State = "Unknown"

            Message = "No se pudo confirmar el resultado."

            Threats = $null
        }

        try {

            $before = Get-MpComputerStatus

            if (($before.AMRunningMode -ne "Normal") -or ($before.AntivirusEnabled -ne $true)) {

                $result.State = "Unavailable"

                $result.Message = "Microsoft Defender no figura como antivirus activo."

            } else {

                $requested = Get-Date

                $deadline = $requested.AddMinutes(30)

                Start-MpScan -ScanType QuickScan -ErrorAction Stop | Out-Null

                $finishedObserved = $null

                do {

                    $state = Get-MpComputerStatus

                    $events = @(Get-WinEvent -FilterHashtable @{

                        LogName = "Microsoft-Windows-Windows Defender/Operational"

                        ID = 1000, 1001, 1002

                        StartTime = $requested.AddSeconds(-1)

                    } -ErrorAction SilentlyContinue)

                    $scanStarts = @($events | Where-Object {

                        ($_.Id -eq 1000) -and ($null -ne $state.QuickScanStartTime) -and ([math]::Abs(($_.TimeCreated - $state.QuickScanStartTime).TotalSeconds) -le 10)
                    })

                    if ($scanStarts.Count -eq 1) {

                        $scanId = Get-ScanId $scanStarts[0]

                        if ($scanId) {

                            $ending = @($events | Where-Object {

                                ($_.Id -in @(1001, 1002)) -and ((Get-ScanId $_) -eq $scanId)
                            })

                            if ($ending.Id -contains 1002) {

                                $result.State = "Cancelled"

                                $result.Message = "Windows informa que el analisis fue cancelado."

                                break
                            }

                            $newEnd = ($null -ne $state.QuickScanEndTime) -and ($null -ne $state.QuickScanStartTime)

                            if ($newEnd) {

                                $newEnd = ($state.QuickScanStartTime -ge $requested.AddSeconds(-2)) -and ($state.QuickScanEndTime -ge $state.QuickScanStartTime)

                                if ($null -ne $before.QuickScanEndTime) {

                                    $newEnd = $newEnd -and ($state.QuickScanEndTime -gt $before.QuickScanEndTime)
                                }
                            }

                            if (($ending.Id -contains 1001) -and $newEnd) {

                                $result.State = "Completed"

                                $result.Message = "Windows confirma que el analisis rapido termino."

                                break
                            }
                        }
                    }

                    $endObserved = ($null -ne $state.QuickScanEndTime) -and ($state.QuickScanEndTime -ge $requested)

                    if ($null -ne $before.QuickScanEndTime) {

                        $endObserved = $endObserved -and ($state.QuickScanEndTime -gt $before.QuickScanEndTime)
                    }

                    if ($endObserved) {

                        if ($null -eq $finishedObserved) {

                            $finishedObserved = Get-Date
                        }

                        if (((Get-Date) - $finishedObserved).TotalSeconds -gt 15) {

                            $result.Message = "Defender registro una nueva finalizacion, pero Aegis no pudo confirmar el evento correspondiente."

                            break
                        }
                    }

                    Start-Sleep -Seconds 3

                } while ((Get-Date) -lt $deadline)

                try {

                    $result.Threats = @(Get-MpThreat | Where-Object {

                        $_.IsActive -eq $true

                    } | ForEach-Object {

                        [string]$_.ThreatName
                    })

                } catch {

                    $result.Threats = $null
                }
            }

        } catch {

            $result.State = "Error"

            $result.Message = "No se pudo iniciar o confirmar el analisis. Consulta Seguridad de Windows."

            $result.Detail = $_.Exception.Message
        }

        $result | ConvertTo-Json -Depth 5 -Compress
        """

        return [

            "-NoLogo",

            "-NoProfile",

            "-NonInteractive",

            "-Command",

            script
        ]
