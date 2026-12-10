# Projeto de Segurança de Software e Aplicacional (SSA) — 2026/2027

**Curso:** Licenciatura em Tecnologias Digitais e Segurança da Informação (LTDSI) — ISCTE Sintra  
**Aplicação de Referência:** [linkding v1.46.2](https://github.com/sissbruecker/linkding/tree/v1.46.2)  
**Change Request Atribuído:** CR-05 — Importação de Bookmarks a partir de URL *(confirmar numeração CR-05 vs. nome do ficheiro CR-06)*  
**Entrega Final:** 18 de Dezembro de 2026 | **Discussão Oral:** 8 de Janeiro de 2027

---

## Estrutura do Repositório

```text
projeto-ssa/
├── README.md
├── parte1-threat-modelling/
│   ├── 00-plano.md                    # Plano de trabalho e cronograma do grupo
│   ├── 01-arquitetura-as-is.md        # Análise AS-IS + DFDs Nível 0 e 1
│   ├── 02-arquitetura-to-be-cr05.md   # Arquitetura TO-BE, DFDs TO-BE e Architecture Delta
│   ├── 03-stride-risco-mitigacoes.md  # (Próximo passo) STRIDE, Análise de Risco e Mitigações
│   ├── registo-uso-ia.md              # Registo obrigatório de uso de IA (norma ISCTE)
│   └── relatorio-final/
│       └── Relatorio_SSA_ParteI_Threat_Modelling.docx  # Relatório Word estruturado (Anexo I)
└── parte2-devsecops/
    └── README.md                      # (A construir) Pipeline CI/CD DevSecOps em Jenkins
```

---

## Como trabalhar neste repositório (Guia para o Grupo)

### 1. Clonar o repositório do grupo
```bash
git clone <URL_DO_REPOSITORIO_GITHUB>
cd <NOME_DO_REPOSITORIO>
```

### 2. Obter a aplicação de referência (`linkding v1.46.2`) localmente
*(A pasta `linkding-v1.46.2/` está no `.gitignore` para não duplicar o repositório upstream.)*
```bash
git clone --depth 1 --branch v1.46.2 https://github.com/sissbruecker/linkding.git linkding-v1.46.2
```

### 3. Fluxo de trabalho recomendado em equipa
- Antes de começar a editar, puxar sempre as últimas alterações: `git pull`
- Trabalhar preferencialmente por secção/ficheiro ou em branches (`git checkout -b parte1-stride`, `git checkout -b parte2-jenkins`) para evitar conflitos.
- Todos os diagramas em Mermaid (`.md`) renderizam automaticamente na interface web do GitHub.
- Registar qualquer utilização de ferramentas de IA em `parte1-threat-modelling/registo-uso-ia.md`.

---

## Estado Atual do Progresso

- [x] Análise dos enunciados (Parte I, Parte II e CR-05)
- [x] Inspeção do código-fonte `linkding v1.46.2` e Arquitetura AS-IS + DFDs
- [x] Arquitetura TO-BE (CR-05), DFDs TO-BE e Architecture Delta
- [ ] Identificação de Ameaças (STRIDE), Análise de Risco e Mitigações
- [ ] Parte II: Pipeline DevSecOps em Jenkins + Security Gates + Relatórios
- [ ] Consolidação do Relatório Final (Anexo I) e teste de reprodutibilidade
