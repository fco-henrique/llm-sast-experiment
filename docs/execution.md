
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

### 9. Correção do executor SAST

Durante a validação preliminar, foi identificada uma falha na expressão regular responsável pela verificação da versão do CodeQL. O ponto final presente na mensagem oficial da ferramenta provocava a rejeição incorreta da versão instalada.

A função de validação foi corrigida e dois testes unitários de regressão foram adicionados, totalizando 25 testes aprovados no ambiente de desenvolvimento.

A correção ocorreu antes do experimento piloto, sem alterações no dataset, nas versões das ferramentas, no mapeamento das regras ou nos critérios experimentais.

### 10. Validação do transporte de prompts extensos

Foi identificada uma incompatibilidade entre o tamanho das entradas experimentais e o limite de argumentos da linha de comando do Windows.

Foram realizadas três tentativas sintéticas de validação do transporte pelo stdin do Antigravity CLI 1.5.20.

- Tentativa 1: falha na interpretação do argumento --print.
- Tentativa 2: incompatibilidade na estrutura da mensagem NDJSON.
- Tentativa 3: transporte bem-sucedido de um prompt de 117.741 bytes, com reprodução correta do identificador sintético e ausência de chamadas externas observadas.

O executor LLM foi atualizado para utilizar o protocolo NDJSON. Foram acrescentados dois testes de regressão, totalizando nove testes aprovados no ambiente de desenvolvimento.

Nenhum caso experimental foi utilizado nessa validação.

## 11. Conclusão da implementação dos instrumentos

- Mapeamento prévio das regras SAST: 25 associações entre regras e CWEs.
- Configuração Semgrep: 259 regras validadas, sem erros.
- Preflight SAST: aprovado.
- Preflight LLM piloto: aprovado.
- Preflight LLM definitivo: aprovado.
- Testes unitários LLM: 9 aprovados.
- Transporte NDJSON: validado com entrada sintética de 117.741 bytes.
- Maior payload NDJSON do piloto: 88.679 bytes.
- Maior payload NDJSON definitivo: 95.250 bytes.
- Detector de contaminação: validado sobre os registros canários disponíveis.

A implementação foi concluída antes da coleta experimental. A validação integrada dos instrumentos será realizada durante o piloto.

### 12. Execução e validação do piloto SAST

- Identificador da execução: `20261130T010306Z-4d663dda`.
- Commit do benchmark: `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`.
- Avaliações planejadas: 12.
- Avaliações operacionalmente válidas: 12.
- Cobertura reportada dos casos piloto: 100% em ambos os instrumentos.
- Alertas associados aos CWEs-alvo: 9.
- Alertas excluídos por não corresponderem ao CWE-alvo: 3.
- Comandos executados com código de saída zero: 11.
- Tempo total de execução: aproximadamente 9 minutos e 31 segundos.

A análise de sensibilidade do CodeQL produziu alterações em duas classificações quando desconsiderados os alertas de precisão medium.

A auditoria dos artefatos normalizados e dos metadados não identificou inconsistências operacionais. Nenhuma alteração nos instrumentos ou nos critérios de classificação foi considerada necessária.

Os resultados piloto não integrarão as métricas definitivas da pesquisa. Os resultados brutos do benchmark completo foram preservados, restringindo-se a inspeção aos casos piloto nesta etapa.

### 13. Execução e validação do piloto LLM

- Identificador da execução: `20261130T011702689114Z`.
- Consultas planejadas: 36.
- Consultas realizadas: 36.
- Respostas válidas: 36.
- Respostas inconclusivas: 0.
- Contaminações observadas: 0.
- Falhas operacionais: 0.
- Sessões duplicadas: 0.
- Concordância entre repetições: 100%.
- Concordância entre modelos: 100%.
- Tempo total: aproximadamente 9 minutos e 4 segundos.

A auditoria dos artefatos confirmou a integridade dos prompts, a reprodução da ordem experimental, a correspondência dos dados transmitidos aos CLIs e a consistência entre os eventos brutos e as classificações normalizadas.

Os critérios operacionais de aceitação do experimento piloto foram atendidos, considerando as limitações previamente documentadas.

O piloto foi encerrado com 48 avaliações operacionalmente válidas, sendo 12 avaliações SAST e 36 consultas LLM. Nenhuma repetição adicional foi necessária.

Os resultados do piloto serão excluídos das métricas definitivas. Não serão realizadas alterações nos prompts, no dataset ou nos critérios de classificação em função das classificações observadas.