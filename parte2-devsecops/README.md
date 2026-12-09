# Parte II — Pipeline DevSecOps (Jenkins)

Esta pasta irá conter a solução completa e reprodutível de CI/CD DevSecOps baseada em **Jenkins** para a aplicação de referência `linkding v1.46.2`:

- `docker-compose.yml` — Infraestrutura de execução (Jenkins + serviços auxiliares).
- `jenkins/` — `Dockerfile` customizado, lista de plugins e *Jenkins Configuration as Code* (`casc.yaml`).
- `Jenkinsfile` — Definição do pipeline (Checkout, Secret Scanning, SAST, SCA, Testes, Build, IaC/Container Scan, Security Gates, Publicação de Artefactos).
- `configs/` — Ficheiros de configuração das ferramentas de segurança selecionadas.
- `security-gates/` — Políticas de avaliação (`PASS` / `UNSTABLE` / `FAIL`), regras de aceitação de risco e scripts de gate.

*(A implementar na Fase 3 do plano, após conclusão do STRIDE e Análise de Risco.)*
