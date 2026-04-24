"""
Detecta ataques de brute force em logs de eventos Windows (4625).
Agrupa falhas por IP/usuário em janela de tempo configurável.
"""

import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from typing import List, Dict


THRESHOLD   = 5    # falhas para disparar alerta
WINDOW_MIN  = 10   # janela de tempo em minutos
DIAS_ATRAS  = 1


@dataclass
class TentativaFalha:
    tempo:    datetime
    usuario:  str
    ip:       str
    estacao:  str


@dataclass
class Alerta:
    tipo:       str
    chave:      str
    contagem:   int
    primeiro:   datetime
    ultimo:     datetime
    tentativas: List[TentativaFalha] = field(default_factory=list)

    def __str__(self) -> str:
        duracao = int((self.ultimo - self.primeiro).total_seconds() / 60)
        return (
            f"[ALERTA] {self.tipo}: '{self.chave}' — "
            f"{self.contagem} falhas em {duracao} min "
            f"({self.primeiro:%H:%M} → {self.ultimo:%H:%M})"
        )


def coletar_falhas_login(dias: int) -> List[TentativaFalha]:
    inicio = (datetime.now() - timedelta(days=dias)).strftime("%Y-%m-%dT%H:%M:%S")
    script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$eventos = Get-WinEvent -FilterHashtable @{{
    LogName   = 'Security'
    Id        = 4625
    StartTime = [datetime]::Parse('{inicio}')
}} -MaxEvents 2000 -ErrorAction SilentlyContinue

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
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=60
        )
        raw = result.stdout.strip()
        if not raw or raw == "[]":
            return []
        dados = json.loads(raw)
        if isinstance(dados, dict):
            dados = [dados]

        falhas = []
        for d in dados:
            try:
                falhas.append(TentativaFalha(
                    tempo=datetime.strptime(d["TimeCreated"], "%Y-%m-%d %H:%M:%S"),
                    usuario=d.get("TargetUser") or "",
                    ip=d.get("IpAddress") or "",
                    estacao=d.get("WorkStation") or "",
                ))
            except (ValueError, KeyError):
                continue
        return falhas

    except Exception as e:
        print(f"[ERRO] {e}", file=sys.stderr)
        return []


def detectar_brute_force(
    falhas: List[TentativaFalha],
    threshold: int,
    window_min: int,
) -> List[Alerta]:
    janela = timedelta(minutes=window_min)
    por_ip: Dict[str, List[TentativaFalha]]      = defaultdict(list)
    por_user: Dict[str, List[TentativaFalha]]    = defaultdict(list)

    for f in falhas:
        if f.ip and f.ip not in ("-", "::1", "127.0.0.1"):
            por_ip[f.ip].append(f)
        if f.usuario and f.usuario not in ("-", ""):
            por_user[f.usuario].append(f)

    alertas: List[Alerta] = []

    for chave, tentativas in {**{"IP:" + k: v for k, v in por_ip.items()},
                               **{"USER:" + k: v for k, v in por_user.items()}}.items():
        tentativas.sort(key=lambda x: x.tempo)
        i = 0
        while i < len(tentativas):
            janela_atual = [tentativas[i]]
            j = i + 1
            while j < len(tentativas) and (tentativas[j].tempo - tentativas[i].tempo) <= janela:
                janela_atual.append(tentativas[j])
                j += 1
            if len(janela_atual) >= threshold:
                tipo = "Brute Force por IP" if chave.startswith("IP:") else "Brute Force por Usuário"
                alertas.append(Alerta(
                    tipo=tipo,
                    chave=chave.split(":", 1)[1],
                    contagem=len(janela_atual),
                    primeiro=janela_atual[0].tempo,
                    ultimo=janela_atual[-1].tempo,
                    tentativas=janela_atual,
                ))
                i = j
            else:
                i += 1

    return sorted(alertas, key=lambda a: a.contagem, reverse=True)


def main():
    print(f"\n  BRUTE FORCE DETECTOR")
    print(f"  Threshold: {THRESHOLD} falhas / {WINDOW_MIN} min\n")

    print("  Coletando eventos 4625...")
    falhas = coletar_falhas_login(DIAS_ATRAS)
    print(f"  {len(falhas)} tentativas de login falho encontradas.\n")

    if not falhas:
        print("  Nenhuma falha encontrada. Execute como Administrador.")
        return

    alertas = detectar_brute_force(falhas, THRESHOLD, WINDOW_MIN)

    if not alertas:
        print(f"  Nenhum padrão de brute force detectado (threshold: {THRESHOLD}).")
    else:
        print(f"  {len(alertas)} alerta(s) detectado(s):\n")
        for a in alertas:
            print(f"  {a}")


if __name__ == "__main__":
    if sys.platform != "win32":
        print("[AVISO] Este script foi feito para Windows.")
    main()
