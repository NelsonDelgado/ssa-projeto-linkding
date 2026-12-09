# Plano de Projeto — Segurança de Software e Aplicacional (SSA)

## Datas Críticas
- **Entrega Final (Relatório + Repositório GitHub):** até **18 de Dezembro de 2026**
- **Discussão Oral:** **8 de Janeiro de 2027** (peso até **100%** sobre a nota do trabalho)
- **Fórmula de Avaliação:** **50% Parte I (Relatório Threat Modelling)** + **50% Parte II (DevSecOps / Jenkins)**

---

## 1. Regras e Pontos de Atenção
- **Aplicação de referência:** `linkding v1.46.2` (`https://github.com/sissbruecker/linkding/tree/v1.46.2`)
- **Change Request atribuído:** **CR-05 — Importação de Bookmarks a partir de URL** *(nota: o ficheiro PDF tem no nome `CR_06`, mas o título interno é `CR-05` — confirmar com a docente).*
- **NÃO implementar código do Change Request** (nem na Parte I nem na Parte II).
- **Registo de Uso de IA:** Obrigatório no relatório (Guia do Conselho Científico do ISCTE, 21 de abril de 2026) — manter atualizado em `registo-uso-ia.md`.
- **Responsible Disclosure:** Apenas se for validada uma vulnerabilidade real e nova em ambiente local controlado (nunca testar instâncias públicas).

---

## 2. Cronograma Atualizado (9 a 18 de Dezembro de 2026)

| Datas | Etapa | Entregável / Marco | Estado |
| :--- | :--- | :--- | :---: |
| **Concluído** | **Fase 0 & 1a** | Clone `linkding v1.46.2` + Análise Arquitetural AS-IS + DFDs AS-IS (`01-arquitetura-as-is.md`) | Concluído |
| **9–10 Dez** | **Fase 1b** | Arquitetura TO-BE (CR-05), DFDs TO-BE e Architecture Delta (`02-arquitetura-to-be-cr05.md`) | Concluído |
| **11–12 Dez** | **Fase 2** | STRIDE (AS-IS vs. CR-05), Análise de Risco, Priorização e Mitigações (`03-stride-risco-mitigacoes.md`) | Pendente |
| **13–15 Dez** | **Fase 3** | Parte II — Infra Jenkins (Docker Compose + JCasC), `Jenkinsfile`, ferramentas (Gitleaks, Bandit, Semgrep, Trivy, Hadolint, testes & build), Security Gates e relatórios | Pendente |
| **16–17 Dez** | **Fase 4** | Consolidação do Relatório Final (Anexo I + Registo IA), `README.md` final da Parte II e teste "em limpo" noutra máquina do grupo | Pendente |
| **18 Dez** | **ENTREGA** | Submissão do Relatório (Parte I) + link GitHub (Parte II) | Pendente |
| **2–7 Jan** | **Fase 5** | Preparação e ensaio da discussão oral por todos os 4 elementos | Pendente |
| **8 Jan** | **ORAL** | Discussão do Projeto | Pendente |

---

## 3. Sugestão de Divisão de Tarefas (Grupo de 4 Elementos)
- **Todos os elementos** devem rever todas as entregas (a discussão oral pode valer até 100% individualmente!).
- **Subgrupo A (2 pessoas) — Parte I (Relatório & Threat Modelling):**
  - Revisão/refinamento dos DFDs AS-IS e TO-BE (versão final limpa para o relatório).
  - STRIDE, Análise de Risco, Mitigações e redação final do relatório (Anexo I).
- **Subgrupo B (2 pessoas) — Parte II (Pipeline DevSecOps Jenkins):**
  - Infraestrutura Docker Compose + Jenkins (JCasC) e `Jenkinsfile`.
  - Configuração das ferramentas SAST/SCA/Secrets/IaC/Container, Security Gates, análise dos findings reais do `linkding v1.46.2` e mapeamento para o CR-05.
- **Cruzamento obrigatório (16–17 Dez):** Subgrupo A testa a reprodutibilidade do pipeline da Parte II seguindo apenas o `README.md`, e Subgrupo B revê a coerência do Threat Modelling e da secção 6.4 (*Implicações para a Parte II*).
