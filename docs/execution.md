
# Registro de execução experimental

## 1. Preparação do ambiente

Data: 29/11/2026

- Ambiente: Windows 11 nativo.
- Python 3.12.5.
- Java JDK 17.0.21.1.
- Semgrep 1.187.0.
- CodeQL 2.27.6.
- CodeQL Java Queries 1.12.2.
- Codex CLI 0.172.0.
- Antigravity CLI 1.5.20.
- Memória RAM: 15,73 GB.
- Processadores lógicos: 12.
- Armazenamento disponível inicialmente: 20,62 GB.

## 2. Ocorrências

- Java 8 inicialmente priorizado no PATH.
- Configuração do Java 17 corrigida.
- Script setup-env.ps1 ajustado para configurar
  o PATH após ativar o ambiente virtual.
- Antigravity CLI passou da versão 1.5.14 para
  1.5.20 durante a preparação, antes da coleta.

## 3. Decisões operacionais

- Centralização do experimento no Windows.
- Utilização de assinaturas existentes.
- Execução sequencial das consultas LLM.
- Configuração experimental centralizada em
  config/experiment.json.

## 4. Validação dos instrumentos

Pendente.

## 5. Experimento piloto

Pendente.

## 6. Congelamento experimental

Pendente.

## 7. Execução definitiva

Pendente.

## 8. Consolidação do dataset

- Candidatos iniciais: 1.210.
- Casos anteriores excluídos: 36.
- Candidatos restantes: 1.174.
- Semente de seleção: 20261129.
- Casos piloto: 6.
- Casos definitivos: 60.
- Famílias identificadas distintas na amostra: 66.
- Casos substituídos: 0.
- Revisão técnica individual: realizada com assistência de IA.
- Aprovação final: realizada pelo pesquisador.
- Manifesto e gabarito: 66 registros cada.
- Entradas experimentais: 6 piloto e 60 definitivas.

A consolidação foi executada com sucesso. A identificação de famílias e a anonimização dos códigos possuem limitações documentadas no protocolo.

A seleção foi concluída antes da execução dos instrumentos experimentais sobre a nova amostra.