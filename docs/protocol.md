# Protocolo experimental — nova execução

**Versão:** 1.0.  
**Data de elaboração:** 29/11/2026.  

## 1. Objetivo e questões de pesquisa

Título: Uma análise comparativa de falsos positivos de LLMs e ferramentas de análise estática na detecção de vulnerabilidades de software.

Objetivo geral: avaliar comparativamente a incidência de falsos positivos de LLMs e ferramentas SAST na detecção dirigida de vulnerabilidades Java, considerando as categorias CWE-78 (OS Command Injection), CWE-79 (Cross-Site Scripting) e CWE-89 (SQL Injection).

- RQ1: Como as LLMs se comparam às ferramentas SAST em relação à incidência de falsos positivos na detecção de vulnerabilidades em Java?
- RQ2: Como o desempenho dessas abordagens varia entre diferentes categorias de vulnerabilidades CWE?
- RQ3: Qual é a relação entre a incidência de falsos positivos e a capacidade de detecção de vulnerabilidades das LLMs e ferramentas SAST?

Objetivos específicos: avaliar os quatro analisadores em casos previamente rotulados; comparar FP e FN; caracterizar variações por CWE; analisar conjuntamente FPR, cobertura e detecção efetiva. As três repetições acrescentam uma análise complementar da estabilidade das LLMs, sem criar nova RQ. Estudo empírico exploratório, quantitativo e pareado por caso; sem inferência causal ou alegação de superioridade universal. Não é avaliação de descoberta aberta de vulnerabilidades nem de qualidade das justificativas.

## 2. Delineamento e parâmetros

| Parâmetro | Definição |
|---|---|
| Host | Windows 11 nativo; sem WSL por padrão |
| Benchmark | OWASP Benchmark Java v1.2; candidato: commit 10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17, confirmar checkout e gabarito |
| SAST | Semgrep CE e CodeQL CLI |
| LLM | GPT via Codex CLI; Gemini via Antigravity CLI |
| Amostra definitiva | 60 novos casos; 10 positivos e 10 negativos por CWE |
| Piloto | 6 novos casos; 1 positivo e 1 negativo por CWE |
| Repetições | 3 sessões independentes de cada LLM por caso, inclusive no piloto |
| SAST | Uma análise estática bem-sucedida por ferramenta e fase, cobrindo o projeto completo; extrair apenas os casos da fase correspondente |
| Semente proposta | 20261129 para seleção; 20261130 para ordem de consultas |
| Orçamento | Zero gasto adicional; assinaturas existentes e ferramentas permitidas |
| Timeout proposto | 180 s por consulta, validar no piloto; fixar antes da coleta definitiva |

Definitivo: 360 consultas LLM (60 x 2 x 3) e 120 classificações SAST (60 x 2), total 480 observações operacionais. Piloto: 36 consultas LLM e 12 classificações SAST, total 48. Total previsto: 396 consultas LLM e 132 classificações SAST, 528 observações. Canários e tentativas técnicas de preparação não integram essas contagens. A análise primária terá 240 unidades caso/analisador (60 x 4), agregando as três rodadas LLM por regra predefinida. Uma classificação SAST é referência fixa nas comparações por rodada, não três observações independentes. Não há cálculo de poder; amostra balanceada por conveniência e viabilidade, sem representar prevalência real.

## 3. Seleção e gabarito

1. Fixar checkout do benchmark, verificar `git rev-parse HEAD`, `git status --short`, licença e SHA-256 do `expectedresults-1.2.csv`. Inventariar todos os candidatos Java com CWE alvo, rótulo oficial e caminho inequívoco. Não presumir que os números do inventário histórico se repetem sem conferência.
2. Excluir os 36 casos anteriores (piloto e definitivo) por source_id, seus duplicados e famílias identificáveis; preservar a lista histórica de exclusão. Não utilizar o desempenho observado na seleção. Se um caso histórico não puder ser identificado, registrar a lacuna antes de sortear.
3. Aplicar triagem objetiva prévia a todo o universo: rótulo válido, arquivo alvo presente, licença compatível, dependências identificáveis, integridade de código, ausência de duplicata exata. Verificar por hash e, quando viável, agrupamento por impressão digital normalizada (comentários e identificadores não semânticos de caso); registrar método, limites e famílias conhecidas. Não afirmar independência semântica de famílias não demonstradas.
4. Gerar lista de candidatos elegíveis e ordem aleatória determinística em cada estrato CWE x rótulo, usando `random.Random(20261129)` e ordenação estável prévia por source_id; documentar versão Python. Reservar primeiro o piloto e depois o definitivo, impedindo duplicatas e sobreposição de famílias identificadas. Usar no máximo um caso por família identificada no conjunto total, se houver disponibilidade; se não houver, suspender e registrar alteração antes de observar resultados.
5. Conferir manualmente os 66 casos candidatos, antes de qualquer avaliação experimental: arquivo, rótulo oficial, alvo, contexto necessário, elegibilidade e família. Se um candidato falhar em critério preestabelecido, usar o próximo na ordem do mesmo estrato; registrar motivo e evidência. Não alegar revisão manual de todos os candidatos: a triagem integral é automatizada e a conferência aprofundada é dos casos reservados. Não substituir após congelamento.
6. Criar `dataset/selection_log.csv`, `dataset/manifest.csv` e `dataset/ground_truth.csv`. Manifesto: case_id opaco, source_id, split, CWE, family_id e método, caminho, commit, hashes do fonte e contexto. Gabarito: case_id, CWE, label, referência oficial, responsável, estado e data reais da conferência. Não alterar rótulos oficiais por opinião de ferramentas; caso ambíguo é inelegível antes da coleta. Aprovação humana documentada, sem alegar revisão independente se houver apenas um pesquisador.

## 4. Instrumentos e contexto

### 4.1 SAST

Usar o projeto original completo, sem execução da aplicação vulnerável. Propostas iniciais: conjuntos locais Java e security-audit do Semgrep CE; suíte java-security-extended do CodeQL. Fixar versões, regras, consultas, licenças, hashes, parâmetros, comando completo e modo de extração após preflight e antes do definitivo. Preferir extração estática sem compilação quando tecnicamente adequada; registrar limites. Verificar cobertura por arquivo e diagnósticos de extração. Não tratar falha de scan/extração como resultado negativo.

Construir `config/rule_mapping.csv` a partir de metadados/documentação dos conjuntos de regras e consultas fixados, antes da avaliação definitiva, sem consultar gabarito ou acertos. Incluir correspondências explícitas com a CWE alvo, mesmo em regras multirrótulo. Registrar rule_id, ferramenta, versão, CWE, precisão declarada quando houver e evidência. Não excluir consultas medium para melhorar o resultado. Análise primária usa conjunto completo fixado; análise complementar predefinida do CodeQL exclui consultas de precisão declarada medium (registrar também os casos e impacto), mantendo demais consultas. Trata-se de filtragem retrospectiva de alertas, não nova execução da ferramenta.

Regra de correspondência: local primário no arquivo alvo e metadado mapeado à CWE solicitada. Deduplicar por caso+CWE+analisador. Alertas de outra categoria ou fora do arquivo não contam para esse desfecho; registrar separadamente. Se houver alerta pertinente, positivo; sem alerta pertinente, negativo apenas com cobertura comprovada. Falhas são ausentes. Esta granularidade não prova localização semântica exata.

### 4.2 LLM

Um único template de prompt em português, compartilhado entre modelos, com ID opaco, CWE alvo, código completo do arquivo alvo, auxiliares necessários e conteúdo de recursos relevantes (inclusive .properties e .sh quando afetarem a análise). O ambiente semântico descrito é o do benchmark, não automaticamente o Windows host; verificar e documentar pressupostos de execução e configuração. Não executar scripts ou aplicações vulneráveis. Definir política de extração de contexto: seguir referências internas e recursos relevantes, registrar lista, hashes e revisão humana, evitar truncamento. Se faltar contexto indispensável antes da seleção definitiva, aplicar critério de exclusão; se descoberto depois, preservar caso e registrar limitação.

Remover comentários que revelem rótulo, usar IDs opacos e não enviar gabarito, resultados, nomes originais desnecessários, outros casos ou histórico. Não alterar lógica; verificar equivalência das transformações. Identificação residual do benchmark e possibilidade de exposição no treinamento devem ser reconhecidas. A CWE é fornecida ao modelo: detecção dirigida, não descoberta livre. SAST tem projeto completo, LLM tem contexto selecionado; não alegar igualdade perfeita de informações.

Resposta JSON: `case_id`, `cwe`, `verdict` (`vulnerable`, `not_vulnerable`, `inconclusive`), `location`, `justification`. Aceitar objeto JSON puro ou um único bloco Markdown JSON sem texto adicional, conforme regra fixa. Validar campos, tipos, identificadores e veredito; não deduzir rótulo da justificativa. Veredito binário é o desfecho; registrar inconsistência de localização/justificativa separadamente, sem modificar rótulo por interpretação retrospectiva. Recusa, timeout, resposta inválida, contaminação e ausência são estados separados.

### 4.3 Sessões, isolamento e custo

Fixar versões CLI, modelo solicitado, parâmetros disponíveis e configuração de conta sem incluir credenciais no repositório. Validar autenticação por assinatura, modo não interativo, acesso autorizado e cotas; impedir uso inadvertido de API cobrada ou créditos adicionais. Não contornar limites nem trocar de conta/modelo para concluir o lote. Registrar modelo efetivo observado quando disponível; se ausente, declarar não verificável e interpretar como avaliação da configuração CLI solicitada. Fallback detectado não é avaliação válida do modelo fixado.

Sessão nova para cada caso/modelo/rodada; diretório temporário fora do repositório, contendo somente o contexto permitido; sem acesso ao gabarito ou resultados. Configurar restrições de leitura/escrita/execução, web, MCP e demais ferramentas, sem desligar proteções do CLI. Verificar por canários de acesso a arquivo sintético inofensivo, comando inofensivo e ferramenta externa; testar também o detector de eventos com registros sintéticos positivos e negativos. Não usar nomes de casos experimentais em canários. A rede necessária ao provedor não implica acesso web autorizado. Confirmar nos eventos brutos cada consulta definitiva. Se não for possível bloquear ou auditar adequadamente uma capacidade externa, interromper preflight; qualquer alternativa de monitoramento sem bloqueio requer aprovação explícita e registro antes do congelamento. Não declarar isolamento absoluto. Preservar configuração efetiva, comandos, logs e limitações, sem publicar segredos.

### 4.4 Controle de isolamento das LLMs

As consultas serão realizadas individualmente, em sessões distintas e diretórios temporários externos ao repositório experimental, utilizando configurações restritivas de acesso a ferramentas.

Os testes canários demonstraram que as interfaces CLI utilizadas não garantem o bloqueio integral de ferramentas externas, particularmente aquelas destinadas à pesquisa web.

Como controle metodológico complementar, todos os eventos produzidos durante as consultas serão armazenados e inspecionados automaticamente. Consultas que apresentarem tentativas ou chamadas de ferramentas externas serão classificadas como inválidas por contaminação experimental, independentemente do sucesso da operação.

As consultas invalidadas serão preservadas nos dados brutos, sem substituição ou repetição automática, e consideradas nas métricas de cobertura e nas análises de sensibilidade.

A ausência de chamadas externas nos registros será interpretada como ausência de contaminação observável, não como garantia de isolamento absoluto.

## 5. Piloto e congelamento

Piloto: seis casos separados, 36 consultas LLM e 12 classificações SAST. Verificar execução SAST, diagnósticos e normalização, integridade de prompts, resposta e logs, separação de sessões, política de contexto, regras de mapeamento, comportamento de canários e capacidade do pipeline de reproduzir métricas em testes sintéticos.

Critérios de passagem: os seis alvos são analisáveis por ambas SAST; todos os 36 registros LLM previstos têm estado rastreável e os seis casos de cada modelo têm pelo menos duas respostas binárias válidas (não necessariamente iguais ou corretas); nenhuma contaminação detectada; nenhum erro de integridade; pipeline testado com exemplos conhecidos; cotas e custo compatíveis com o plano. Se falhar, corrigir instrumento e revalidar piloto, preservar todas as tentativas. Não ajustar regras/prompts para aumentar acertos observados. Nenhum caso/família piloto entra no definitivo.

Após piloto, congelar protocolo, manifesto/gabarito aprovados, ordem planejada, contexto, prompts, mapeamento, versões e configuração por commit Git/tag e SHA-256. Registrar mudanças e motivo antes da coleta definitiva. Não declarar pré-registro público se houver somente commit local. Evitar disponibilizar gabarito a agentes.

## 6. Coleta definitiva

Executar Semgrep e CodeQL novamente no checkout fixado, salvando JSON/SARIF e logs. Conferir extração/cobertura, sem mudar regras após observar acertos. Processar somente casos definitivos. Para LLMs, gerar antecipadamente ordem pseudorrandômica com semente 20261130: três blocos de rodada, em cada bloco embaralhar casos e alternar a ordem dos dois modelos (equilibrar quem inicia); uma consulta por combinação caso/modelo/rodada, concorrência 1. Registrar ordem planejada e real. Preservar stdout, stderr, eventos JSONL, resposta integral, metadados, hashes, horários, status, modelo solicitado/observado, duração e exit code. Dados brutos são imutáveis; escrita atômica e IDs únicos.

Sem repetição de respostas válidas, sem escolher melhor resposta. Não fazer retry automático na coleta definitiva. Se ocorrer limite de uso, pausar e continuar apenas consultas ainda não iniciadas, dentro da mesma configuração. Tentativas iniciadas e falhas ficam registradas. Se a cota impedir completar o plano, publicar cobertura e dados ausentes ou suspender a coleta; não reduzir a amostra retrospectivamente nem substituir modelo. Se uma mudança de instrumento for indispensável, preservar lote anterior como separado e aprovar nova versão antes de nova coleta; não combinar lotes incompatíveis.

## 7. Classificação e três repetições

Para cada rodada LLM, preservar veredito e estado. Para cada caso/modelo, aplicar maioria sobre as três consultas planejadas: ao menos dois vereditos binários iguais e válidos -> veredito agregado; caso contrário -> sem decisão agregada. Uma resposta inconclusiva ou inválida nunca é voto negativo. Se não houver maioria, registrar se houve inconclusão, discordância ou falha operacional (podem coexistir). Uma execução contaminada ou fallback é inválida; investigar e interromper novas consultas se houver evidência de falha de isolamento. Nunca substituir respostas por opinião do pesquisador.

| Rótulo oficial | Veredito binário | Classe |
|---|---|---|
| Positivo | Positivo | TP |
| Positivo | Negativo | FN |
| Negativo | Positivo | FP |
| Negativo | Negativo | TN |

SAST: uma classificação por caso. LLM: três classificações por rodada e uma agregada por maioria. Gabarito cruzado somente no processamento. A comparação principal mede SAST versus configuração LLM de três consultas agregadas, não custo equivalente ou LLM de chamada única. Relatar duração/quantidade de consultas e desempenho de cada rodada como complemento. Não tratar 360 consultas como 360 casos independentes.

## 8. Métricas e análise

| Indicador | Fórmula |
|---|---|
| FPR (principal) | FP/(FP+TN) |
| Recall | TP/(TP+FN) |
| Precision | TP/(TP+FP) |
| FNR | FN/(FN+TP) |
| FDR | FP/(FP+TP) |
| F1 | 2TP/(2TP+FP+FN) |
| Accuracy | (TP+TN)/(TP+FP+TN+FN) |
| Cobertura | casos com veredito binário válido / casos planejados |
| Detecção efetiva | TP / total de positivos planejados |

Denominador zero = NA. Mostrar numeradores e denominadores. Escopo primário: classificação agregada por caso no conjunto disponível de cada analisador, com cobertura, detecção efetiva e limites de incerteza devidos a ausências. Comparação pareada complementar: interseção dos casos com classificação binária de todos os quatro analisadores; mostrar composição por rótulo e CWE. Não confundir cobertura real com tamanho da interseção. Essa ordem de análise é uma mudança em relação à execução anterior, para não esconder perdas por abstenção; manter ambos os escopos. Complementarmente, calcular por rodada LLM, com referência SAST fixa, sem somar as SAST repetidamente. Apresentar média e faixa do FPR/recall por rodada quando definidos, e proporções de casos com três vereditos binários unânimes, discordância entre vereditos binários, e uma ou mais inconclusões/falhas (categorias podem se sobrepor), denominador 60. Não escolher a rodada mais favorável.

Sensibilidade a ausências: A_pos e A_neg são casos positivos e negativos sem decisão. Recall inferior = TP/N_pos; superior = (TP+A_pos)/N_pos. FPR inferior = FP/N_neg; superior = (FP+A_neg)/N_neg. Calcular também F1 e Accuracy sob cenário pessimista (ausências positivas como FN e negativas como FP) e otimista (ausências positivas como TP e negativas como TN), sem alterar os registros reais. Separar esse cenário da filtragem de precisão medium do CodeQL.

- RQ1: contagens, FPR e cobertura globais, em pontos percentuais; métricas complementares, escopo comum e limites de sensibilidade.
- RQ2: métricas por CWE; mostrar 10 positivos e 10 negativos planejados por categoria, denominadores efetivos e cobertura. Um FP representa 10 pp no FPR por categoria se todos os negativos forem conclusivos.
- RQ3: FPR e detecção efetiva na amostra completa, Recall condicional e FNR em conjunto, gráfico de dispersão; análise descritiva do compromisso observado, sem causalidade nem correlação inferencial com quatro analisadores.

Sem testes de significância planejados. Não generalizar resultados para outros modelos, CWEs ou prevalências. Gerar automaticamente tabelas e figuras a partir do CSV de métricas, mantendo versão e hashes dos dados de entrada.

## 9. Repositório e pipeline

Um único projeto Windows; scripts Python orquestram CLIs sem agentes autônomos responsáveis por decisões metodológicas. Estrutura mínima:

```
llm-sast-experiment/
  README.md
  docs/protocol.md
  docs/execution.md
  config/experiment.json
  config/prompt.txt
  config/rule_mapping.csv
  config/semgrep/
  dataset/selection_log.csv
  dataset/manifest.csv
  dataset/ground_truth.csv
  dataset/cases/
  inputs/pilot/
  inputs/main/
  scripts/01_prepare_dataset.py
  scripts/02_run_sast.py
  scripts/03_run_llm.py
  scripts/04_process_results.py
  scripts/05_generate_results.py
  tests/
  raw/pilot/sast/
  raw/pilot/llm/
  raw/main/sast/
  raw/main/llm/
  results/classifications.csv
  results/round_classifications.csv
  results/metrics.csv
  results/sensitivity.csv
  results/stability.csv
  results/figures/
  requirements.txt
  .gitignore
```

Checkout benchmark e bases CodeQL em diretórios locais ignorados pelo Git; manter instruções de aquisição, commit e hashes. Dados brutos e configurações permitidas preservados em pacote privado durante coleta, não necessariamente no histórico Git; repositório registra scripts, manifesto, versão, hashes e documentação. Não publicar credenciais, cache, home de CLIs, dados pessoais ou instaladores. `docs/execution.md` é diário único (data, comando, alteração, status e evidência), não gerar novo relatório a cada passo. Comandos e flags concretos entram em `config/experiment.json` após preflight; o protocolo não contém versões inventadas. Publicação posterior com revisão de licenças e informações pessoais.

## 10. Ameaças à validade e critérios de encerramento

Construção: gabarito oficial, mapeamento prévio, unidade arquivo+CWE, distinção entre abstenção e erro; não comprova correção semântica de justificativas. Interna: contexto diferente, dependências, interfaces, modelo efetivo possivelmente indisponível, execução em momentos distintos, isolamento limitado; mitigar com contexto verificado, canários, sessões independentes, ordem fixada e logs. Externa: benchmark público/sintético, possível exposição no treinamento, somente Java e três CWEs, configurações específicas. Conclusão: amostra exploratória, famílias possivelmente dependentes, três repetições não independentes por caso, ausências; análise por caso, cobertura, sensibilidade e descrição da estabilidade.

Encerramento: verificar 66 casos e hashes, registros previstos e estados, reprocessamento a partir dos dados brutos sem intervenção manual, conferência independente dos CSVs e figuras, publicação do pacote após revisão de licenças e segredos, atualização do artigo com os novos resultados (sem misturar resultados históricos). Registrar falhas e desvios reais, não retroagir aprovações.

## 11. Próxima etapa: preflight Windows

Confirmar Python, Git, Java quando necessário, Semgrep CE nativo, CodeQL win64, Codex CLI e Antigravity CLI, versões observadas, autenticação sem cobrança adicional, RAM/armazenamento, licenças e condições de uso, suporte a execução não interativa e telemetria. Os modelos solicitados e as versões finais serão escolhidos antes do piloto e congelados após a validação, não presumidos a partir da execução anterior. Se Windows nativo não funcionar para algum componente, documentar o impedimento e solicitar aprovação antes de adotar alternativa; não criar dois projetos.

Referências operacionais: https://semgrep.dev/products/community-edition/ ; https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli . Base metodológica interna: protocolo anterior v2 e relatório de consolidação Etapa 8, preservados no arquivo histórico da pesquisa.

### Identificação de famílias e seleção dos casos

A identificação de famílias será realizada por meio de hashes SHA-256 dos códigos originais e de suas representações normalizadas. A normalização desconsidera comentários, espaços e identificadores específicos dos casos gerados pelo benchmark, preservando os demais elementos do código.

Será selecionado, no máximo, um representante de cada família identificada, considerando conjuntamente as amostras piloto e definitiva.

A triagem automatizada será complementada pela revisão manual dos casos reservados, verificando a disponibilidade do contexto auxiliar necessário à análise. Caso um candidato não satisfaça os critérios de elegibilidade, será utilizado o próximo candidato da ordem aleatória previamente estabelecida no mesmo estrato.

O método de identificação de famílias não garante a detecção de todas as similaridades semânticas existentes entre os códigos.

## Triagem inicial do dataset

- Casos disponíveis no benchmark: 2.740.
- Candidatos pertencentes aos CWEs selecionados: 1.210.
- Casos anteriores excluídos: 36.
- Candidatos restantes: 1.174.
- Famílias normalizadas distintas entre os candidatos restantes: 1.173.
- Exclusões adicionais por duplicidade com casos anteriores: 0.
- Sorteio: ainda não realizado.
- Elegibilidade relativa ao contexto auxiliar: pendente.

Artefatos gerados:
- dataset/selection_log.csv
- dataset/excluded_cases.csv

A triagem inicial confirmou a disponibilidade de candidatos suficientes em todos os estratos, antes da revisão de contexto.

### Contexto auxiliar e ambiente semântico

As versões das bibliotecas utilizadas pelos casos experimentais serão extraídas do arquivo pom.xml da revisão fixada do benchmark.

As entradas fornecidas às LLMs incluirão o código-fonte integral do caso, as dependências locais relevantes, as configurações necessárias à interpretação do comportamento e as versões das bibliotecas pertinentes.

Para os casos dependentes de comandos de sistema, será considerado o ambiente Linux como referência semântica, independentemente do sistema operacional utilizado para executar as ferramentas de análise.

A recuperação do contexto será realizada antes da coleta experimental, sem utilizar os resultados das ferramentas como critério de inclusão, exclusão ou modificação das entradas.

O gabarito oficial, os resultados anteriores e os identificadores internos de seleção não serão disponibilizados aos modelos.

### Mapeamento das regras SAST

O mapeamento entre as regras SAST e as categorias CWE será estabelecido previamente à coleta experimental, utilizando exclusivamente os metadados declarados pelas ferramentas.

Para o Semgrep, serão consideradas regras aplicáveis à linguagem Java com associação explícita às categorias investigadas no campo metadata.cwe. Para o CodeQL, serão consideradas consultas pertencentes à suíte java-security-extended com associação explícita às categorias investigadas nas tags external/cwe.

A análise principal incluirá todos os níveis de precisão e confiança das regras mapeadas. Adicionalmente, será realizada uma análise de sensibilidade do CodeQL, desconsiderando os alertas provenientes de consultas com precisão declarada como medium.

Os alertas serão associados aos casos experimentais considerando o arquivo-alvo e a categoria CWE investigada. Múltiplos alertas pertinentes ao mesmo caso não representarão múltiplas classificações positivas.

A ausência de alertas somente será interpretada como classificação negativa quando houver evidência de que o caso foi efetivamente analisado.

O mapeamento será armazenado em config/rule_mapping.csv e versionado antes da execução experimental.

### Controle de interrupções e continuidade experimental

A execução definitiva estará vinculada a um commit Git congelado, com verificação da integridade dos instrumentos e das entradas experimentais.

Os resultados serão armazenados incrementalmente, preservando os registros individuais das consultas e seus respectivos eventos brutos.

Em caso de interrupção, a continuidade será permitida exclusivamente para consultas ainda não iniciadas. Consultas iniciadas sem resultado conclusivo serão registradas como interrompidas e não serão repetidas, mesmo quando não for possível confirmar seu envio ao provedor.

Falhas operacionais, respostas inválidas, contaminações e consultas não executadas serão preservadas como ocorrências distintas e consideradas nas análises de cobertura e sensibilidade.

Não serão permitidas alterações metodológicas, substituições de modelos, modificações de prompts ou retentativas automáticas durante a coleta definitiva.