# Demo Script — Devin × BofA Test Coverage
# Gravação recomendada: 12–15 minutos
# Formato: narração em voz alta sobre a tela do Devin

---

## SETUP ANTES DE GRAVAR

[ ] Repo `bofa-banking-demo` publicado no GitHub (pode ser privado)
[ ] Devin conectado ao repo via GitHub integration
[ ] Janela do Devin em tela cheia, fonte grande (acessibilidade)
[ ] Notificações do sistema desligadas
[ ] Segunda aba aberta com o PR final (caso a demo ao vivo falhe)
[ ] Roteiro impresso ou num segundo monitor

---

## ATO 1 — WIKI: O DEVIN ENTENDE O CODEBASE (0:00–3:00)
*Persona alvo: Chief Architect*

### 0:00 — Narração de abertura (fale enquanto abre o Devin)

"Vou começar mostrando algo que não parece óbvio mas é o que diferencia
o Devin de um autocomplete: antes de escrever uma linha, ele lê o codebase.

Isso é o que o BofA precisaria para garantir que os testes gerados
respeitam a arquitetura dos services — não introduzindo anti-patterns."

### 0:20 — Digite no Devin

PROMPT:
"Read the bofa-banking-demo repository and give me:
1. A summary of each service and what it does
2. Which OCC-critical code paths have zero test coverage
3. What test infrastructure is missing in the audit-logger service"

### 0:35 — Enquanto o Devin processa (fale por cima)

"Perceba que eu não estou apontando os problemas. Estou pedindo para
ele descobrir. Isso é o que aconteceria com um repositório real do BofA —
o Devin leria centenas de arquivos e identificaria os gaps."

### 1:30 — Quando o Devin responder (leia o output em voz alta, parcialmente)

"Exatamente o que eu esperava. Ele identificou:
- transaction-service: 0% de cobertura em processTransfer()
- auth-service: edge cases de token não testados
- audit-logger: zero infraestrutura de teste — sem pytest, sem fixtures

E ele listou o bug que plantei: customer_id não pseudonymizado
no log_pii_access_event. Encontrou em menos de 2 minutos."

---

## ATO 2 — GERAÇÃO DE TESTES: O ATO MAIS IMPRESSIONANTE (3:00–9:00)
*Persona alvo: Security Engineer + VP de Engineering*

### 3:00 — Narração de transição

"Agora vem a parte que importa para o exame OCC. Vou pedir ao Devin
para fazer o que levaria semanas ao time: configurar a infraestrutura
de testes do audit-logger do zero e escrever os testes dos paths críticos."

### 3:20 — Digite no Devin

PROMPT:
"For the audit-logger service:
1. Configure complete pytest infrastructure (pytest, pytest-mock, pytest-cov, conftest.py)
2. Write comprehensive tests for _mask_pii_string() covering ALL edge cases:
   - SSN patterns
   - Credit card numbers (with and without spaces/dashes)
   - Account numbers at boundary lengths (7, 8, 17, 18 digits)
   - Multiple PII types in the same string
   - Empty string and None input
3. Write tests for log_pii_access_event() that expose the bug where customer_id is not pseudonymized
4. Open a PR with all changes"

### 3:40 — Enquanto o Devin trabalha (fale devagar, deixe silêncios)

"O Devin está fazendo em paralelo o que um engineer levaria horas:
lendo o código, entendendo os padrões, configurando o pytest,
criando fixtures, escrevendo os casos de teste.

E não é autocomplete — ele está gerando os edge cases específicos
que um auditor OCC vai procurar. Valores de limite: 7 dígitos
que não são account number, 8 dígitos que são. SSN com e sem hífen.
Cartão de crédito com espaço, com traço, sem separador.

Isso é o trabalho que o time pequeno do BofA não tem tempo de fazer
enquanto está em feature delivery."

### 6:00 — PR aparece no GitHub (mude para a aba do PR)

"O Devin abriu o PR. Vamos ver o que ele gerou."

*Clique nos arquivos do PR. Mostre:*

1. `requirements.txt` atualizado com pytest, pytest-mock, pytest-cov
2. `conftest.py` criado com fixtures para log_store mock e encryption_key
3. `test_audit_logger.py` — role devagar pelos testes

### 6:30 — Leia 2–3 testes em voz alta (escolha os mais impressionantes)

"Olha esse teste aqui:

```python
def test_mask_pii_string_credit_card_with_dashes(audit_logger):
    result = audit_logger._mask_pii_string('Card: 4532-1234-5678-9012')
    assert '4532' not in result
    assert result.endswith('9012')
```

E esse — que expõe o bug:

```python
def test_log_pii_access_event_pseudonymizes_customer_id(audit_logger, mock_log_store):
    audit_logger.log_pii_access_event('user-123', 'CUSTOMER-456', ['name', 'ssn'])
    written = mock_log_store.write.call_args[0][1]
    entry = json.loads(written)
    # This test FAILS on the current code — customer_id is logged raw
    assert entry['customer_id'] != 'CUSTOMER-456'
    assert len(entry['customer_id']) == 16  # pseudonymized hash
```

Esse teste vai falhar no código atual — e é exatamente isso que o
OCC precisa ver: que o time conhece o bug e tem um teste que documenta
a expectativa correta enquanto o fix está sendo desenvolvido."

### 8:00 — Mostre o relatório de cobertura no PR

"E o Devin rodou o coverage. O audit-logger saiu de 0% para 87%
de cobertura nos paths OCC-críticos. Em 4 minutos de execução."

---

## ATO 3 — ESCALA: MÚLTIPLOS SERVICES EM PARALELO (9:00–12:00)
*Persona alvo: VP de Engineering*

### 9:00 — Volte para o Devin, abra segunda sessão

"Agora o que muda tudo para um time pequeno: paralelismo.
Enquanto o Devin ainda está refinando os testes do audit-logger,
eu abro uma segunda sessão para o auth-service."

### 9:15 — Segunda janela do Devin, novo prompt

PROMPT:
"For the auth-service TokenValidationService:
Write JUnit 5 tests for validateToken() covering:
- Null and empty token
- Malformed JWT (1 segment, 2 segments, 4 segments)
- Expired token (exactly at TTL boundary and 1ms past)
- Token from wrong environment (STAGING token in PRODUCTION)
- Revoked token
- Token with MFA not completed
- Signature verification failure
Use Mockito for TokenRepository and SessionManager mocks.
Open a PR."

### 9:30 — Mostre o dashboard com as duas sessões rodando

"Dois Devins trabalhando em paralelo. audit-logger e auth-service
ao mesmo tempo. O time não precisou parar nenhuma feature para isso.

Se eu quisesse, poderia abrir mais duas sessões para
transaction-service e pii-data-service agora mesmo.
Quatro services em paralelo — o que levaria meses ao time
pequeno acontece em horas."

### 10:30 — Quando o segundo PR aparecer, mostre rapidamente

"Segundo PR. JUnit 5, Mockito configurado, todos os edge cases
que eu listei — e alguns que o Devin adicionou por conta própria
baseado na leitura do código.

Vou pausar aqui e mostrar o número que importa."

### 11:00 — SLIDE DE ROI (prepare um slide simples para cortar)

"Antes do Devin:
- audit-logger: 0% → rodei agora: 87% nos paths OCC-críticos
- auth-service: 0% → rodando agora

Para fazer isso manualmente:
- Configurar pytest no audit-logger: 2–3 horas de um engineer sênior
- Escrever esses 23 casos de teste: 1–2 dias
- Fazer o mesmo para auth-service: mais 1–2 dias

Total estimado com o time atual: 2–3 sprints só para esses dois services.

Com Devin: 8 minutos de execução + 30 minutos de code review.

Multiplica por 12 services. Esse é o delta antes do exame OCC."

---

## FECHAMENTO DA GRAVAÇÃO (12:00–13:00)

### 12:00 — Última cena: o PR aberto no GitHub

"O que o time do BofA recebe ao final não é uma promessa de testes.
É um PR com código real, cobertura documentada, e um teste
que já identificou um bug de PII que o time não sabia que existia.

O engineer abre o PR, revisa, aprova. A responsabilidade continua
sendo humana. O Devin fez o trabalho pesado."

### 12:30 — Última fala (corte para slide)

"Isso é o que 'end-to-end process transformation' significa
na prática para o time de engenharia do BofA —
a frase que o Hari usou no Semafor este ano.

Não é sugestão de código. É execução."

[CORTE]

---

## ROTEIRO DE FALLBACK (se algo travar ao vivo)

### Fallback Nível 1 — Demo trava mas Devin responde
"Enquanto ele processa, deixa eu mostrar o PR que gravei
durante o ensaio — para vocês verem o output final."
→ Muda para aba com PR pré-gravado

### Fallback Nível 2 — Internet cai / Devin offline
"Vou mostrar a gravação que fiz ontem do mesmo flow —
as mesmas perguntas, o mesmo repositório."
→ Abre vídeo gravado (grave antes, sempre)

### Fallback Nível 3 — GitHub fora do ar
→ Tenha os arquivos gerados salvos localmente em PDF
→ Mostre o diff manualmente no VS Code

---

## CHECKLIST FINAL PRÉ-GRAVAÇÃO

[ ] Repo no GitHub com todos os 4 services
[ ] Devin conectado e consegue ler o repo
[ ] Teste manual: Devin consegue criar arquivo e abrir PR no repo
[ ] Vídeo de backup gravado (mesmo script, sessão anterior)
[ ] Slides de ROI prontos para corte (formato limpo, fundo escuro)
[ ] Microfone testado, nível de voz adequado
[ ] Resolução da tela: 1920x1080, fonte grande no browser
[ ] Gravação: OBS ou Loom — MP4, qualidade alta
