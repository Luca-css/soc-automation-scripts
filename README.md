# soc-automation-scripts

Scripts Python para automação de rotinas de SOC — atualmente, detecção de brute force em eventos de logon do Windows.

![CI](https://github.com/Luca-css/soc-automation-scripts/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

O repositório contém o script `brute_force_detector.py`, que lê falhas de logon (Event ID **4625**) do log *Security* do Windows, agrupa as tentativas por **IP de origem** e por **usuário alvo** e gera alertas quando o número de falhas dentro de uma janela de tempo atinge um limite configurável.

Não há dependências externas: apenas a biblioteca padrão do Python e o PowerShell nativo do Windows.

## Funcionalidades

- Coleta de até 2.000 eventos 4625 via `Get-WinEvent` (PowerShell), com período configurável em dias.
- Agrupamento das falhas por IP de origem e por usuário alvo.
- Detecção por janela de tempo com limite (`--threshold`) e tamanho de janela (`--window`) configuráveis.
- Ignora origens locais ou vazias (`-`, `::1`, `127.0.0.1`) e usuários vazios.
- Alertas ordenados pela quantidade de falhas, com horário da primeira e da última tentativa.

## Como funciona

1. **Coleta** — um script PowerShell consulta o log *Security* (`Id = 4625`, `StartTime` = agora − N dias) e devolve `TimeCreated`, `TargetUserName`, `IpAddress` e `WorkstationName` em JSON.
2. **Parsing** — `parse_falhas()` converte o JSON em objetos `TentativaFalha`, descartando registros sem data válida.
3. **Detecção** — `detectar_brute_force()` ordena as tentativas de cada grupo (IP ou usuário) e, a partir de cada tentativa, conta quantas ocorrem dentro da janela. Se a contagem atingir o limite, gera um `Alerta` e continua a análise após o fim daquela janela.

| Regra | Agrupamento | Condição padrão |
|---|---|---|
| Brute Force por IP | `IpAddress` | ≥ 5 falhas em 10 minutos |
| Brute Force por Usuário | `TargetUserName` | ≥ 5 falhas em 10 minutos |

## Requisitos

- Python 3.10 ou superior
- Windows com PowerShell 5.1+
- Auditoria de logon habilitada (*Audit Logon* → Failure)
- Execução como Administrador (leitura do log *Security*)

## Instalação e uso

```powershell
git clone https://github.com/Luca-css/soc-automation-scripts.git
cd soc-automation-scripts

# Padrão: último 1 dia, 5 falhas em 10 minutos
python brute_force_detector.py

# Limites personalizados
python brute_force_detector.py --threshold 10 --window 30 --days 7
```

| Opção | Padrão | Descrição |
|---|---|---|
| `--threshold` | `5` | Falhas dentro da janela para disparar alerta |
| `--window` | `10` | Tamanho da janela, em minutos |
| `--days` | `1` | Quantos dias para trás consultar |

## Exemplo de saída

```text
  BRUTE FORCE DETECTOR
  Threshold: 5 falhas / 10 min

  Coletando eventos 4625...
  58 tentativas de login falho encontradas.

  3 alerta(s) detectado(s):

  [ALERTA] Brute Force por IP: '10.0.20.15' — 31 falhas em 6 min (02:14 → 02:20)
  [ALERTA] Brute Force por Usuário: 'administrador' — 24 falhas em 6 min (02:14 → 02:20)
  [ALERTA] Brute Force por Usuário: 'svc_backup' — 7 falhas em 4 min (02:16 → 02:20)
```

## Testes

Os testes não dependem de Windows: a chamada ao PowerShell é simulada com `monkeypatch`.

```bash
pip install pytest ruff
pytest
ruff check . && ruff format --check .
```

## Estrutura do projeto

```text
soc-automation-scripts/
├── brute_force_detector.py      # coleta, parsing, detecção e CLI
├── tests/
│   └── test_brute_force_detector.py
├── .github/workflows/ci.yml     # lint + testes (Python 3.11 e 3.12)
├── pyproject.toml
├── LICENSE
└── README.md
```

## Aviso legal

Ferramenta destinada a uso defensivo. Execute apenas em sistemas que você administra ou para os quais possui autorização expressa. Os alertas são indicativos e devem ser validados por um analista antes de qualquer ação de resposta.

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE).
