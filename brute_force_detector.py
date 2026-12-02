"""
Detecta ataques de brute force em logs de eventos Windows (4625).
Agrupa falhas por IP/usuário em janela de tempo configurável.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

THRESHOLD = 5  # falhas para disparar alerta
WINDOW_MIN = 10  # janela de tempo em minutos
DIAS_ATRAS = 1
MAX_EVENTOS = 2000

IPS_IGNORADOS = ("-", "::1", "127.0.0.1")
USUARIOS_IGNORADOS = ("-", "")
FORMATO_TEMPO = "%Y-%m-%d %H:%M:%S"


@dataclass
class TentativaFalha:
    tempo: datetime
    usuario: str
    ip: str
    estacao: str


@dataclass
class Alerta:
    tipo: str
    chave: str
    contagem: int
    primeiro: datetime
    ultimo: datetime
    tentativas: list[TentativaFalha] = field(default_factory=list)

    def __str__(self) -> str:
        duracao = int((self.ultimo - self.primeiro).total_seconds() / 60)
        return (
            f"[ALERTA] {self.tipo}: '{self.chave}' — "
            f"{self.contagem} falhas em {duracao} min "
            f"({self.primeiro:%H:%M} → {self.ultimo:%H:%M})"
        )


def montar_script_powershell(inicio: str, max_eventos: int = MAX_EVENTOS) -> str:
    """Monta o script PowerShell que extrai eventos 4625 do log Security como JSON."""
    return f"""
$ErrorActionPreference = 'SilentlyContinue'
$eventos = Get-WinEvent -FilterHashtable @{{
    LogName   = 'Security'
    Id        = 4625
    StartTime = [datetime]::Parse('{inicio}')
}} -MaxEvents {max_eventos} -ErrorAction SilentlyContinue

if (-not $eventos) {{ Write-Output '[]'; exit }}

$lista = foreach ($ev in $eventos) {{
    $xml  = [xml]$ev.ToXml()
    $data = $xml.Event.EventData.Data
    $props = @{{}}
    foreach ($d in $data) {{ if ($d.Name) {{ $props[$d.Name] = $d.'#text' }} }}
    [PSCustomObject]@{{
        TimeCreated = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        TargetUser  = $props['TargetUserName']
        IpAddress   = $props['IpAddress']
        WorkStation = $props['WorkstationName']
    }}
}}
$lista | ConvertTo-Json -Depth 2
"""


def parse_falhas(raw: str) -> list[TentativaFalha]:
    """Converte a saída JSON do PowerShell em uma lista de TentativaFalha.

    Registros com data inválida ou sem ``TimeCreated`` são ignorados.
    """
    raw = raw.strip()
    if not raw or raw == "[]":
        return []
    dados = json.loads(raw)
    if isinstance(dados, dict):
        dados = [dados]

    falhas: list[TentativaFalha] = []
    for d in dados:
        try:
            falhas.append(
                TentativaFalha(
                    tempo=datetime.strptime(d["TimeCreated"], FORMATO_TEMPO),
                    usuario=d.get("TargetUser") or "",
                    ip=d.get("IpAddress") or "",
                    estacao=d.get("WorkStation") or "",
                )
            )
        except (ValueError, KeyError, TypeError):
            continue
    return falhas


def coletar_falhas_login(dias: int) -> list[TentativaFalha]:
    """Coleta eventos 4625 dos últimos ``dias`` via PowerShell (somente Windows)."""
    inicio = (datetime.now() - timedelta(days=dias)).strftime("%Y-%m-%dT%H:%M:%S")
    script = montar_script_powershell(inicio)
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return parse_falhas(result.stdout)
    except Exception as e:
        print(f"[ERRO] {e}", file=sys.stderr)
        return []


def detectar_brute_force(
    falhas: list[TentativaFalha],
    threshold: int,
    window_min: int,
) -> list[Alerta]:
    """Agrupa falhas por IP e por usuário e gera alertas por janela de tempo.

    Para cada grupo, uma janela começa em cada tentativa e inclui as tentativas
    seguintes dentro de ``window_min`` minutos. Se a janela atingir ``threshold``,
    um alerta é gerado e a busca continua após a janela.
    """
    janela = timedelta(minutes=window_min)
    por_ip: dict[str, list[TentativaFalha]] = defaultdict(list)
    por_user: dict[str, list[TentativaFalha]] = defaultdict(list)

    for f in falhas:
        if f.ip and f.ip not in IPS_IGNORADOS:
            por_ip[f.ip].append(f)
        if f.usuario and f.usuario not in USUARIOS_IGNORADOS:
            por_user[f.usuario].append(f)

    grupos = {
        **{"IP:" + k: v for k, v in por_ip.items()},
        **{"USER:" + k: v for k, v in por_user.items()},
    }

    alertas: list[Alerta] = []
    for chave, tentativas in grupos.items():
        tentativas.sort(key=lambda x: x.tempo)
        i = 0
        while i < len(tentativas):
            janela_atual = [tentativas[i]]
            j = i + 1
            while j < len(tentativas) and (tentativas[j].tempo - tentativas[i].tempo) <= janela:
                janela_atual.append(tentativas[j])
                j += 1
            if len(janela_atual) >= threshold:
                tipo = (
                    "Brute Force por IP" if chave.startswith("IP:") else "Brute Force por Usuário"
                )
                alertas.append(
                    Alerta(
                        tipo=tipo,
                        chave=chave.split(":", 1)[1],
                        contagem=len(janela_atual),
                        primeiro=janela_atual[0].tempo,
                        ultimo=janela_atual[-1].tempo,
                        tentativas=janela_atual,
                    )
                )
                i = j
            else:
                i += 1

    return sorted(alertas, key=lambda a: a.contagem, reverse=True)


def _inteiro_positivo(valor: str) -> int:
    n = int(valor)
    if n < 1:
        raise argparse.ArgumentTypeError("deve ser um inteiro >= 1")
    return n


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detecta brute force em eventos 4625 do Windows Security Log."
    )
    parser.add_argument(
        "--threshold",
        type=_inteiro_positivo,
        default=THRESHOLD,
        help=f"falhas na janela para disparar alerta (padrão: {THRESHOLD})",
    )
    parser.add_argument(
        "--window",
        type=_inteiro_positivo,
        default=WINDOW_MIN,
        help=f"janela de tempo em minutos (padrão: {WINDOW_MIN})",
    )
    parser.add_argument(
        "--days",
        type=_inteiro_positivo,
        default=DIAS_ATRAS,
        help=f"quantos dias para trás consultar (padrão: {DIAS_ATRAS})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)

    print("\n  BRUTE FORCE DETECTOR")
    print(f"  Threshold: {args.threshold} falhas / {args.window} min\n")

    print("  Coletando eventos 4625...")
    falhas = coletar_falhas_login(args.days)
    print(f"  {len(falhas)} tentativas de login falho encontradas.\n")

    if not falhas:
        print("  Nenhuma falha encontrada. Execute como Administrador.")
        return

    alertas = detectar_brute_force(falhas, args.threshold, args.window)

    if not alertas:
        print(f"  Nenhum padrão de brute force detectado (threshold: {args.threshold}).")
    else:
        print(f"  {len(alertas)} alerta(s) detectado(s):\n")
        for a in alertas:
            print(f"  {a}")


if __name__ == "__main__":
    if sys.platform != "win32":
        print("[AVISO] Este script foi feito para Windows.")
    main()
