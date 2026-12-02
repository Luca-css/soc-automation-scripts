import json
import subprocess
from datetime import datetime, timedelta

import pytest

import brute_force_detector as bfd

BASE = datetime(2026, 4, 24, 10, 0, 0)


def tentativa(minuto: int, usuario: str = "admin", ip: str = "10.0.0.5") -> bfd.TentativaFalha:
    return bfd.TentativaFalha(
        tempo=BASE + timedelta(minutes=minuto), usuario=usuario, ip=ip, estacao="WS01"
    )


def test_parse_falhas_lista_valida():
    raw = json.dumps(
        [
            {
                "TimeCreated": "2026-04-24 10:00:00",
                "TargetUser": "admin",
                "IpAddress": "10.0.0.5",
                "WorkStation": "WS01",
            },
            {
                "TimeCreated": "2026-04-24 10:01:00",
                "TargetUser": None,
                "IpAddress": None,
                "WorkStation": None,
            },
        ]
    )
    falhas = bfd.parse_falhas(raw)
    assert len(falhas) == 2
    assert falhas[0].tempo == BASE
    assert falhas[0].usuario == "admin"
    assert falhas[1].usuario == "" and falhas[1].ip == "" and falhas[1].estacao == ""


def test_parse_falhas_objeto_unico_vira_lista():
    raw = json.dumps({"TimeCreated": "2026-04-24 10:00:00", "TargetUser": "bob"})
    falhas = bfd.parse_falhas(raw)
    assert [f.usuario for f in falhas] == ["bob"]


@pytest.mark.parametrize("raw", ["", "   ", "[]"])
def test_parse_falhas_vazio(raw):
    assert bfd.parse_falhas(raw) == []


def test_parse_falhas_ignora_registros_invalidos():
    raw = json.dumps(
        [
            {"TimeCreated": "data-invalida", "TargetUser": "x"},
            {"TargetUser": "sem-data"},
            {"TimeCreated": "2026-04-24 10:00:00", "TargetUser": "ok"},
        ]
    )
    assert [f.usuario for f in bfd.parse_falhas(raw)] == ["ok"]


def test_detecta_brute_force_por_ip_e_usuario():
    falhas = [tentativa(m) for m in range(5)]
    alertas = bfd.detectar_brute_force(falhas, threshold=5, window_min=10)
    tipos = sorted(a.tipo for a in alertas)
    assert tipos == ["Brute Force por IP", "Brute Force por Usuário"]
    assert all(a.contagem == 5 for a in alertas)
    ip_alerta = next(a for a in alertas if a.tipo == "Brute Force por IP")
    assert ip_alerta.chave == "10.0.0.5"
    assert ip_alerta.primeiro == BASE
    assert ip_alerta.ultimo == BASE + timedelta(minutes=4)


def test_abaixo_do_threshold_nao_alerta():
    falhas = [tentativa(m) for m in range(4)]
    assert bfd.detectar_brute_force(falhas, threshold=5, window_min=10) == []


def test_tentativas_fora_da_janela_nao_alertam():
    # 5 falhas espaçadas de 5 em 5 minutos: nenhuma janela de 10 min contém 5
    falhas = [tentativa(m * 5) for m in range(5)]
    assert bfd.detectar_brute_force(falhas, threshold=5, window_min=10) == []


def test_limite_da_janela_e_inclusivo():
    falhas = [tentativa(0), tentativa(10)]
    alertas = bfd.detectar_brute_force(falhas, threshold=2, window_min=10)
    assert len(alertas) == 2  # IP e usuário


@pytest.mark.parametrize("ip", ["-", "::1", "127.0.0.1", ""])
def test_ips_locais_ou_vazios_sao_ignorados(ip):
    falhas = [tentativa(m, usuario=f"u{m}", ip=ip) for m in range(10)]
    assert bfd.detectar_brute_force(falhas, threshold=3, window_min=10) == []


def test_usuario_alvo_de_varios_ips():
    falhas = [tentativa(m, usuario="svc_backup", ip=f"10.0.0.{m}") for m in range(6)]
    alertas = bfd.detectar_brute_force(falhas, threshold=5, window_min=10)
    assert len(alertas) == 1
    assert alertas[0].tipo == "Brute Force por Usuário"
    assert alertas[0].chave == "svc_backup"
    assert alertas[0].contagem == 6


def test_janelas_separadas_geram_alertas_separados_ordenados():
    falhas = [tentativa(m, usuario="-") for m in range(3)]
    falhas += [tentativa(60 + m, usuario="-") for m in range(4)]
    alertas = bfd.detectar_brute_force(falhas, threshold=3, window_min=10)
    assert [a.contagem for a in alertas] == [4, 3]


def test_str_do_alerta():
    alerta = bfd.Alerta(
        tipo="Brute Force por IP",
        chave="10.0.0.5",
        contagem=7,
        primeiro=BASE,
        ultimo=BASE + timedelta(minutes=3),
    )
    assert str(alerta) == (
        "[ALERTA] Brute Force por IP: '10.0.0.5' — 7 falhas em 3 min (10:00 → 10:03)"
    )


def test_script_powershell_contem_parametros():
    script = bfd.montar_script_powershell("2026-04-24T00:00:00", max_eventos=50)
    assert "Id        = 4625" in script
    assert "[datetime]::Parse('2026-04-24T00:00:00')" in script
    assert "-MaxEvents 50" in script


def test_coletar_falhas_usa_subprocess(monkeypatch):
    saida = json.dumps([{"TimeCreated": "2026-04-24 10:00:00", "TargetUser": "admin"}])

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "powershell"
        return subprocess.CompletedProcess(cmd, 0, stdout=saida, stderr="")

    monkeypatch.setattr(bfd.subprocess, "run", fake_run)
    falhas = bfd.coletar_falhas_login(1)
    assert [f.usuario for f in falhas] == ["admin"]


def test_coletar_falhas_sem_powershell_retorna_vazio(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise FileNotFoundError("powershell")

    monkeypatch.setattr(bfd.subprocess, "run", fake_run)
    assert bfd.coletar_falhas_login(1) == []


def test_parse_args_padroes_e_customizados():
    padrao = bfd.parse_args([])
    assert (padrao.threshold, padrao.window, padrao.days) == (5, 10, 1)
    custom = bfd.parse_args(["--threshold", "8", "--window", "30", "--days", "7"])
    assert (custom.threshold, custom.window, custom.days) == (8, 30, 7)
    with pytest.raises(SystemExit):
        bfd.parse_args(["--threshold", "0"])


def test_main_imprime_alertas(monkeypatch, capsys):
    monkeypatch.setattr(bfd, "coletar_falhas_login", lambda dias: [tentativa(m) for m in range(5)])
    bfd.main([])
    out = capsys.readouterr().out
    assert "2 alerta(s) detectado(s)" in out
    assert "Brute Force por IP: '10.0.0.5'" in out
