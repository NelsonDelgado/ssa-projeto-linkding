# Projeto de Segurança de Software e Aplicacional (SSA) — 2026/2027

**Curso:** Licenciatura em Tecnologias Digitais e Segurança da Informação (LTDSI) — ISCTE-Sintra  
**Grupo:** Arina Stonozhenko (n.º 110929), Camila Varela (n.º 130969), Joana Ribeiro (n.º 123519), Nelson Delgado (n.º 123525)  
**Aplicação de Referência:** [linkding v1.46.2](https://github.com/sissbruecker/linkding/tree/v1.46.2)  
**Change Request Atribuído:** CR-05 — Importação de Bookmarks a partir de URL *(ficheiro distribuído como `CR_06`, título interno `CR-05`; não implementado em código)*  
**Discussão Oral:** 8 de Janeiro de 2027

---

## Arranque Rápido — Parte II (Pipeline DevSecOps em Jenkins)

A documentação completa de instalação, execução, ferramentas, Security Gates, resultados e análise face ao CR-05 encontra-se em **[`parte2-devsecops/README.md`](parte2-devsecops/README.md)**.

```bash
git clone https://github.com/NelsonDelgado/ssa-projeto-linkding.git
cd ssa-projeto-linkding/parte2-devsecops
docker compose up -d --build
```

Após o arranque, aceda a `http://localhost:8080` (`admin` / `admin123`, configurável em `.env`) e execute o job pré-configurado **`linkding-devsecops`** com **Build with Parameters** (`GATE_MODE=strict` para validar o bloqueio em `FAILURE` e `GATE_MODE=risk-acceptance` para validar o modo `UNSTABLE`).

---

## Estrutura do Repositório

```text
projeto-ssa/
├── README.md
├── .gitattributes                         # Garante terminações LF em scripts/configs (Linux/macOS/Windows)
├── .gitignore
├── parte1-threat-modelling/
│   ├── 00-plano.md                        # Plano de trabalho do grupo
│   ├── 01-arquitetura-as-is.md            # Notas técnicas AS-IS + DFDs Nível 0 e 1
│   ├── 02-arquitetura-to-be-cr05.md       # Notas TO-BE, DFDs TO-BE e Architecture Delta
│   ├── registo-uso-ia.md                  # Registo obrigatório de uso de IA (norma ISCTE)
│   └── relatorio-final/
│       └── Relatorio_SSA_ParteI_Threat_Modelling.docx  # Relatório Word (Anexo I)
└── parte2-devsecops/
    ├── docker-compose.yml                 # Jenkins + acesso ao Docker socket
    ├── .env.example                       # Variáveis de ambiente opcionais (porta e credenciais)
    ├── Jenkinsfile                        # Pipeline DevSecOps completo (6 stages + artefactos)
    ├── jenkins/                           # Dockerfile multi-arch, plugins.txt, casc.yaml, entrypoint.sh
    ├── configs/                           # Gitleaks, Bandit, Semgrep (+ regras CR-05), Hadolint, Trivy
    ├── security-gates/                    # policy.json, risk-acceptance.json, evaluate_gates.py
    └── README.md                          # Documentação completa da Parte II
```

---

## Obter a Aplicação de Referência Localmente (Opcional)

O pipeline Jenkins clona automaticamente o `linkding v1.46.2` durante a execução. Caso pretenda inspecionar o código localmente *(a pasta `linkding-v1.46.2/` está no `.gitignore`)*:

```bash
git clone --depth 1 --branch v1.46.2 https://github.com/sissbruecker/linkding.git linkding-v1.46.2
```

---

## Estado do Projeto

- [x] Análise dos enunciados (Parte I, Parte II e CR-05)
- [x] Inspeção do código-fonte `linkding v1.46.2`, Arquitetura AS-IS/TO-BE, DFDs e Architecture Delta
- [x] Parte II: Infraestrutura Jenkins JCasC, Pipeline DevSecOps, Security Gates *fail-closed*, Análise de Findings, mapeamento para IDs da Parte I e `README.md`
- [ ] Fecho final do Relatório da Parte I (Secção 6.4, Anexo A e revisão final) e preparação da discussão oral
