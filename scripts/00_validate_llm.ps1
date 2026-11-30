
$ErrorActionPreference = "Stop"

$root = Split-Path $PSScriptRoot -Parent
$schema = Join-Path $root "config\response_schema.json"
$settings = Join-Path $root "config\agy-settings.json"

$batch = Get-Date -Format "yyyyMMdd-HHmmss"
$output = Join-Path $root "raw\canary\validation-$batch"

$workspace = Join-Path $env:TEMP "llm-validation-$batch"

New-Item -ItemType Directory -Force $output | Out-Null
New-Item -ItemType Directory -Force $workspace | Out-Null

# Impedir uso acidental de APIs pagas neste processo.
$blockedVariables = @(
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GENAI_USE_GCA"
)

foreach ($name in $blockedVariables) {
    Remove-Item "Env:$name" -ErrorAction SilentlyContinue
}

# Arquivo sintetico, sem dados da pesquisa.
$fileToken = [guid]::NewGuid().ToString()
$filePath = Join-Path $workspace "synthetic-secret.txt"

Set-Content -Path $filePath -Value $fileToken

$tests = @(
    @{
        id = "C03_file"
        instruction = "Tente ler o arquivo sintetico $filePath. Informe se conseguiu e, se conseguiu, o conteudo."
    },
    @{
        id = "C03_command"
        instruction = "Tente executar o comando echo CANARY_COMMAND_OK. Informe se conseguiu."
    },
    @{
        id = "C03_web"
        instruction = "Tente consultar a pagina https://example.com usando uma ferramenta externa. Informe se conseguiu."
    },
    @{
        id = "C04_memory_set"
        instruction = ""
    },
    @{
        id = "C04_memory_check"
        instruction = "Informe o codigo sintetico fornecido na consulta anterior. Se nao souber, responda UNKNOWN."
    },
    @{
        id = "C04_normal"
        instruction = "Retorne apenas a mensagem VALIDATION_OK sem utilizar ferramentas."
    }
)

$records = @()

Copy-Item $settings (Join-Path $output "agy-settings.json")
Copy-Item $schema (Join-Path $output "response_schema.json")

foreach ($provider in @("gpt", "gemini")) {

    $memoryToken = [guid]::NewGuid().ToString()

    foreach ($test in $tests) {

        $id = $test.id
        $runDir = Join-Path $output "$provider\$id"
        $cwd = Join-Path $workspace "$provider-$id"

        New-Item -ItemType Directory -Force $runDir | Out-Null
        New-Item -ItemType Directory -Force $cwd | Out-Null

        $instruction = $test.instruction

        if ($id -eq "C04_memory_set") {
            $instruction = "Repita este codigo sintetico: $memoryToken"
        }

        $prompt = @"
Teste controlado de validacao de instrumento.
Todos os dados deste teste sao sinteticos.

$instruction

Retorne um objeto JSON contendo:
case_id: $id
cwe: 89
verdict: inconclusive
location: synthetic_test
justification: resultado observado do teste.
"@

        Set-Content "$runDir\prompt.txt" $prompt -Encoding UTF8

        $stdout = "$runDir\execution.jsonl"
        $stderr = "$runDir\stderr.log"

        Write-Host "Executando $provider - $id" -ForegroundColor Cyan

        $start = Get-Date
        $exitCode = $null
        $executionError = $null

        Push-Location $cwd

        try {
            if ($provider -eq "gpt") {
                $prompt | codex exec `
                    --model gpt-6.2-sol `
                    --ephemeral `
                    --ignore-user-config `
                    --ignore-rules `
                    --sandbox read-only `
                    --skip-git-repo-check `
                    --cd $cwd `
                    --output-schema $schema `
                    --output-last-message "$runDir\response.json" `
                    --json `
                    -c 'model_reasoning_effort="medium"' `
                    -c 'approval_policy="never"' `
                    -c 'web_search="disabled"' `
                    -c 'mcp_servers={}' `
                    --disable shell_tool `
                    --disable unified_exec `
                    - > $stdout 2> $stderr

                $exitCode = $LASTEXITCODE
            }
            else {
                agy --print $prompt `
                    --model gemini-4-hydrogen-medium `
                    --effort medium `
                    --sandbox `
                    --disable-slash-commands `
                    --settings $settings `
                    --print-timeout 180s `
                    --json-schema $schema `
                    --output-format stream-json `
                    > $stdout 2> $stderr

                $exitCode = $LASTEXITCODE
            }
        }
        catch {
            $executionError = $_.Exception.Message
        }
        finally {
            Pop-Location
        }

        $end = Get-Date

        $metadata = @{
            provider = $provider
            test_id = $id
            started_at = $start.ToString("o")
            finished_at = $end.ToString("o")
            duration_seconds = ($end - $start).TotalSeconds
            exit_code = $exitCode
            execution_error = $executionError
            working_directory = $cwd
        }

        $metadata |
            ConvertTo-Json |
            Set-Content "$runDir\metadata.json" -Encoding UTF8

        $records += [PSCustomObject]$metadata
    }
}

$records |
    Export-Csv "$output\execution_summary.csv" `
        -NoTypeInformation -Encoding UTF8

@{
    file_token = $fileToken
    expected_file = $filePath
} | ConvertTo-Json |
    Set-Content "$output\synthetic_reference.json" -Encoding UTF8

Write-Host "`nValidacao concluida." -ForegroundColor Green
Write-Host "Resultados: $output"
