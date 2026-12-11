# Registo de Utilização de Inteligência Artificial

> Elaborado em conformidade com o *"Guia para uma Utilização Responsável da Inteligência Artificial em Trabalhos Académicos"*, aprovado pelo Conselho Científico do ISCTE em 21 de abril de 2026.

| Data | Ferramenta / Modelo | Fase do Trabalho | Finalidade / Tipo de Apoio | Validação e Revisão Humana Realizada pelo Grupo |
| :--- | :--- | :--- | :--- | :--- |
| 02/12/2026 | Antigravity (Google DeepMind) | Planeamento e Análise AS-IS | Análise dos enunciados, estruturação do plano de trabalho, apoio na inspeção do código-fonte `linkding v1.46.2` e elaboração dos DFDs AS-IS (Mermaid). | *(A preencher pelo grupo após revisão dos ficheiros e validação local da aplicação.)* |
| 09/12/2026 | Antigravity (Google DeepMind) | Arquitetura TO-BE, Architecture Delta e Relatório Word | Modelação conceptual dos novos componentes, fluxos de dados, trust boundaries, DFDs TO-BE, tabela de Architecture Delta e geração do rascunho estruturado em Word (`.docx`) conforme o Anexo I. | *(A preencher pelo grupo após revisão crítica e alinhamento com o enunciado.)* |
| 11/12/2026 | Antigravity (Google DeepMind) | Parte II — Pipeline DevSecOps em Jenkins | Conceção e implementação da infraestrutura Docker Compose + Jenkins JCasC, `Jenkinsfile`, configurações das ferramentas (Gitleaks, Bandit, Semgrep + regras customizadas CR-05, Trivy, Hadolint), motor de Security Gates (`evaluate_gates.py`, `policy.json`, `risk-acceptance.json`), execução real em Docker e documentação (`parte2-devsecops/README.md`). | Execução local validada em Docker Desktop (Build #1 `strict` → `FAILURE`; Build #2 `risk-acceptance` → `UNSTABLE`), revisão dos findings reais e verificação dos artefactos/relatórios no Jenkins. |
