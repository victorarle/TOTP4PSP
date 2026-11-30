# Arquivo de contas cifrado com senha (desenho, 29/11/2026)

Desenho aprovado pelo Victor em 29/11/2026 e implementado no mesmo ramo, hoje sobre `main` = `154c304` (v0.3.2). Conferido no Mac e no PPSSPP. No PSP (PSP-3000, 29/11/2026), o Victor testou a build sobre a v0.3.1 e depois a sobre a v0.3.2: o teclado abre, a senha destrava e a lista aparece. A derivação de 10.000 iterações levou 1,58 s. Lançado como v0.4.0 em 29/11/2026. Onde a implementação mudou um detalhe do desenho, o texto abaixo já está atualizado.

Resumo: um arquivo novo, `ms0:/PSP/COMMON/OTPAUTH_KEYS.ENC`, gerado no Mac a partir do `OTPAUTH_KEYS` de hoje, cifrado com uma senha que é digitada no teclado na tela do PSP toda vez que o app abre. Se o `.ENC` existe, o app lê só ele; se não existe, lê o texto puro como hoje. O formato do `OTPAUTH_KEYS` não muda e o app continua sem gravar nada no cartão.

## 1. Modelo de ameaça

**Protege:**
- O cartão ou o PSP nas mãos de outra pessoa (perda, roubo, empréstimo, assistência): sem a senha, o arquivo não revela nomes de contas nem segredos.
- O arquivo copiado e atacado num computador: o custo de cada tentativa de senha é multiplicado pelo número de iterações, e a senha recomendada (seção 4) deixa a busca fora de alcance.
- Arquivo alterado (de propósito ou por defeito do cartão): é detectado antes de decifrar. O app nunca mostra código calculado a partir de dados alterados.

**Não protege:**
- Enquanto o `OTPAUTH_KEYS` em texto puro continuar no cartão (até a migração da seção 9 terminar), nada está protegido.
- Restos do texto puro em espaço livre do cartão FAT e em cópias de segurança antigas (seção 9).
- Senha fraca ou escolhida de cabeça. A cifragem não compensa uma senha curta.
- Alguém olhando a tela: o teclado do sistema mostra o que é digitado (a estrutura do diálogo não tem modo de senha).
- O PSP ligado com o app aberto: depois de destravado, os segredos ficam na memória e os códigos na tela.
- Programa adulterado: quem tem acesso de escrita ao cartão pode trocar o `EBOOT.PBP` (ou instalar um plugin) por um que guarde a senha digitada.
- Reposição de um `.ENC` antigo: um arquivo válido mais velho, cifrado com a mesma senha, é aceito (o efeito é só ver a lista antiga).
- O tamanho: o arquivo cifrado tem o tamanho do texto puro mais 48 bytes, o que dá uma ideia do número de contas.
- O Mac onde o arquivo é gerado e o autenticador do celular, que continua sendo a fonte principal.

Esquecer a senha não tranca nada de vez: o `.ENC` é refeito a partir do autenticador principal.

## 2. Formato do `OTPAUTH_KEYS.ENC`

Arquivo binário. Tamanho total = 48 + *n* bytes, onde *n* é o tamanho do texto puro (0 ≤ *n* ≤ 65.536).

| Posição | Tamanho | Campo | Conteúdo |
|---|---|---|---|
| 0 | 7 | assinatura | ASCII `TOTPENC` |
| 7 | 1 | versão | `0x01` |
| 8 | 4 | iterações | inteiro sem sinal, 32 bits, byte mais significativo primeiro |
| 12 | 16 | sal | 16 bytes aleatórios, novos a cada cifragem |
| 28 | *n* | texto cifrado | o conteúdo de um `OTPAUTH_KEYS`, cifrado |
| 28 + *n* | 20 | MAC | HMAC-SHA1 completo (160 bits) dos bytes 0 a 28 + *n* − 1 |

A versão define todos os algoritmos; não há campos de escolha. Outra assinatura ou outra versão é "arquivo inválido".

**Chaves a partir da senha:**

```
MK    = PBKDF2-HMAC-SHA1(senha, sal, iterações, 20 bytes)      (um bloco só)
K_enc = HMAC-SHA1(MK, "TOTP4PSP enc")
K_mac = HMAC-SHA1(MK, "TOTP4PSP mac")
```

A senha entra como bytes ASCII, exatamente como digitada (sem cortar espaços, sem normalizar).

**Cifragem** (fluxo em modo contador), com *j* = 0, 1, 2, …:

```
bloco_j   = HMAC-SHA1(K_enc, j em 4 bytes, mais significativo primeiro)     (20 bytes)
cifrado   = texto puro XOR (bloco_0 ‖ bloco_1 ‖ …)
```

**Autenticação** (cifrar e depois autenticar):

```
MAC = HMAC-SHA1(K_mac, assinatura ‖ versão ‖ iterações ‖ sal ‖ texto cifrado)
```

Tudo o que vem antes do MAC é autenticado: assinatura, versão, iterações, sal e texto cifrado. Como o cabeçalho tem tamanho fixo e o MAC são sempre os últimos 20 bytes, o tamanho do arquivo também fica autenticado.

**Ordem de leitura no app:**
1. Estrutura (sem senha): tamanho ≥ 48 e ≤ 48 + 65.536, assinatura, versão, iterações entre 1 e o teto. Falhou: "arquivo inválido", o teclado nem abre.
2. Deriva `MK`, `K_enc`, `K_mac`; calcula o MAC e compara com o do arquivo em tempo constante.
3. Só com o MAC certo: decifra e entrega as linhas ao mesmo leitor do `OTPAUTH_KEYS`.
4. Apaga da memória senha, `MK`, chaves e fluxo.

Não há campo de nonce separado: ver a seção 3.

## 3. Escolha da cripto

**Recomendação: manter a construção sobre HMAC-SHA1** (PBKDF2 + fluxo em contador + MAC), reaproveitando o `hmac-sha1/`, **com três mudanças** em relação ao rascunho das propostas.

### Revisão da construção

| Ponto | Situação |
|---|---|
| Separação de chaves | Cifra e MAC usam chaves diferentes, derivadas de `MK` com rótulos distintos. Nenhuma chave serve a dois fins. |
| PBKDF2 com saída maior que o hash | **Mudança 1.** Tirar 40 bytes do PBKDF2-HMAC-SHA1 custa dois blocos ao PSP, mas o atacante só precisa do bloco que dá a chave do MAC: ele pagaria metade. Por isso o PBKDF2 gera um bloco só (20 bytes) e as duas chaves saem dele por HMAC. Defensor e atacante pagam o mesmo. |
| Reutilização de nonce | **Mudança 2.** Num fluxo, repetir chave + nonce entrega o XOR de dois textos, e aqui os textos são previsíveis (`otpauth://totp/…`). Como a chave já depende do sal e o sal é sorteado a cada cifragem, a chave nunca se repete e o contador sempre começa em zero numa chave nova. Um nonce separado viria do mesmo sorteio e não acrescentaria nada, então o campo saiu. A regra passa a ser uma só: **sal novo a cada cifragem**; a ferramenta sorteia com `secrets` e não tem opção para fixar o sal. |
| Comparação do MAC | Em tempo constante (acumula o XOR dos 20 bytes e testa no fim), no PSP e no Mac (`hmac.compare_digest`). MAC inteiro, sem truncar. |
| Arquivo truncado | Menos de 48 bytes: "arquivo inválido". Qualquer outro corte: o MAC não confere. Bytes a mais no fim: idem. |
| Arquivo adulterado | Assinatura ou versão: "arquivo inválido". Iterações, sal, texto cifrado ou MAC: o MAC não confere, e nada é decifrado. |
| Iterações adulteradas para um número enorme | Travaria o PSP calculando. O app recusa valores acima de um teto antes de derivar: 200.000 por enquanto (`ENC_MAX_ITERATIONS`), a acertar para cerca de 10 vezes o valor escolhido na seção 5. Baixar as iterações não ajuda o atacante: muda a chave e o MAC falha. |
| Senha errada × arquivo danificado | **Não dá para distinguir.** A chave do MAC vem da senha; MAC errado pode ser qualquer um dos dois. A tela diz isso (seção 6) e a ferramenta do Mac imprime o SHA-256 do `.ENC`, para conferir a cópia do cartão com `shasum`. |
| SHA-1 | As colisões conhecidas do SHA-1 não atingem o HMAC nem o PBKDF2. A segurança fica limitada pela senha, não pelos 160 bits. |
| Texto conhecido | O começo do texto é previsível. Num fluxo gerado por HMAC isso só revela os bytes do fluxo daquelas posições, não a chave nem o resto. |
| Limite do contador | Arquivo de no máximo 65.536 bytes (3.277 blocos): o contador de 32 bits nunca volta a zero. |
| Custo no PSP | **Mudança 3.** O PBKDF2 guarda o estado do SHA-1 depois dos blocos de chave (interno e externo) e parte deles a cada iteração: 2 compressões por iteração, em vez das 4 de chamar `hmac_sha1()` inteiro. É a forma que o atacante usa; sem ela o PSP pagaria o dobro pelo mesmo resultado. Usa só `SHA1_Init`/`SHA1_Update`/`SHA1_Final`, que já estão no `hmac-sha1/`. |

O risco que sobra é o de toda construção montada à mão: erro de implementação. A defesa é que cada peça é padrão (PBKDF2 da RFC 8018, HMAC da RFC 2104, cifrar e depois autenticar) e o formato inteiro é conferido por duas implementações independentes: o C do app e o Python da ferramenta (`hashlib`/`hmac`, que usam o OpenSSL). Os testes da seção 8 cruzam as duas.

### Alternativa descartada: Monocypher

Monocypher (um arquivo `.c` de licença livre, com auditoria publicada) daria ChaCha20-Poly1305 e Argon2i.

- **A favor:** cifra autenticada pronta, sem composição manual; Argon2i exige memória, o que encarece o ataque com placas de vídeo, coisa que o PBKDF2-HMAC-SHA1 não faz.
- **Contra:** alguns milhares de linhas de código de terceiros num app que hoje não tem nenhuma além do SHA-1; a biblioteca padrão do Python não tem ChaCha20-Poly1305 nem Argon2, então a ferramenta do Mac dependeria de pacotes instalados (`cryptography`, `argon2-cffi`) ou viraria um programa em C compilado junto; perde-se a conferência cruzada com uma implementação independente que já vem no Mac; e o ganho do Argon2i no PSP é incerto: processador de 222 a 333 MHz, binário em `-O0`, aritmética de 64 bits em 32 bits, poucos megabytes disponíveis, tempo não medido.
- **O que decide:** nos dois casos o PSP é ordens de grandeza mais lento que o hardware do atacante, e o trabalho que cabe em 2 s no PSP é pequeno para ele. Quem segura o ataque é o tamanho da senha. A vantagem do Argon2i equivale a poucos bits; uma letra a mais na senha dá 4,7.

Se o Victor quiser usar senha curta (8 a 10 caracteres), nenhuma das duas opções protege o arquivo copiado.

## 4. Entrada da senha

### Teclado na tela do sistema

Conferido em `pspdev/psp/sdk/include/psputility_osk.h` e `psputility.h` (PSPDEV `v20261101`) e no exemplo oficial do PSPSDK (`src/samples/utility/osk/main.c`, lido do repositório público; a instalação local não traz os exemplos de `utility`). Os stubs `sceUtilityOskInitStart`, `sceUtilityOskShutdownStart`, `sceUtilityOskUpdate` e `sceUtilityOskGetStatus` estão em `libpsputility.a`, que o `Makefile` já liga.

**Convivência com o laço de `sceGu`.** O diálogo não toma a tela: o app continua dono do laço e chama o teclado a cada quadro. A ordem do exemplo oficial, que é a do laço do `main.c`:

```
guStart()  →  desenho do app  →  sceGuFinish()  →  sceGuSync(0, 0)
→  sceUtilityOskGetStatus():
       VISIBLE → sceUtilityOskUpdate(1)          (o teclado se desenha por cima do quadro do app)
       QUIT    → sceUtilityOskShutdownStart()
       NONE    → o diálogo terminou: ler o resultado
→  sceDisplayWaitVblankStart()  →  flipScreen()
```

Enquanto o teclado está aberto, o app desenha só o fundo e o cabeçalho e não lê os botões. O texto volta em `SceUtilityOskData.outtext` e `result` diz se foi cancelado (`PSP_UTILITY_OSK_RESULT_CANCELLED`).

Três pontos dos headers que pedem cuidado:
- **Estados.** O `psputility_osk.h` define um `SceUtilityOskState` com seis valores, mas o comentário de `sceUtilityOskGetStatus()` manda usar `pspUtilityDialogState` (cinco valores, numeração diferente), e é este que o exemplo usa. O app usa `PSP_UTILITY_DIALOG_*`.
- **Campo `unk_24`.** O header diz "Pass 0"; o exemplo oficial passa 1. O app segue o exemplo e isso entra no teste do aparelho.
- **Campos comuns.** `base.size`, idioma e troca de X/O lidos do sistema (`PSP_SYSTEMPARAM_ID_INT_LANGUAGE`, `PSP_SYSTEMPARAM_ID_INT_BUTTON_SWAP`) e as prioridades das threads como no exemplo (17, 19, 18, 16).

**Codificação.** `desc`, `intext` e `outtext` são `unsigned short *`: uma unidade de 16 bits por caractere, terminada em zero. O header não dá nome à codificação; o exemplo trata cada unidade como um código de caractere e só imprime as de 32 a 127. Para não depender de mais nada, **a senha é só ASCII imprimível** (códigos 32 a 126): o app converte cada unidade em um byte e, se vier algo fora dessa faixa, trata como senha errada sem derivar; a ferramenta do Mac recusa cifrar com senha fora dessa faixa. Isso também elimina o problema de acentos com mais de uma forma de codificar. O teclado abre só com letras, dígitos e símbolos latinos (`PSP_UTILITY_OSK_INPUTTYPE_LATIN_*`, constante `OSK_INPUT` no `main.c`; o exemplo oficial passa 0, que libera tudo, e é o valor de reserva se a máscara der problema no aparelho), limite de 64 caracteres. Depois que o teclado fecha, o app repõe o estado de desenho do `sceGu` que ele usa, porque o teclado desenha com o mesmo motor gráfico.

**Memória para o diálogo: risco a conferir no aparelho.** O `main.c` declara `PSP_HEAP_THRESHOLD_SIZE_KB(0)`. Pelo `src/libcglue/glue.c` do PSPSDK, isso faz o heap do app ocupar todo o maior bloco livre de memória (`sceKernelMaxFreeMemSize()` menos o limiar, que aqui é zero; o padrão seria 512 KB). O teclado do sistema precisa de memória para carregar os módulos dele; não achei nos headers quanto. Implementado: reserva de 4 MB (`PSP_HEAP_THRESHOLD_SIZE_KB(4096)`), valor de partida a confirmar no PSP. O app usa pouca memória (duas fontes, a lista de contas); se o teclado não abrir, a tela mostra o código de erro devolvido, para ajustar.

**PPSSPP.** O binário do PPSSPP 1.19.2 instalado traz `PSPOskDialog` e as quatro funções, então o diálogo existe no emulador. Mas o emulador não carrega módulos de verdade (não revela o problema de memória) e a prévia automática (`test/preview.sh`) usa botões roteirizados que não chegam ao teclado do emulador. Na prévia, a senha vem fixa pela compilação `-DUI_PREVIEW`; o teclado de verdade só se testa no PSP.

### Tamanho mínimo da senha

Conta contra o arquivo copiado. Uma tentativa de senha custa `iterações` HMAC-SHA1. Uma placa de vídeo de ponta faz da ordem de 2 × 10¹⁰ HMAC-SHA1 por segundo (o hashcat em WPA2, que é PBKDF2-HMAC-SHA1 com 8.192 HMAC por tentativa, dá cerca de 2,3 a 2,7 milhões de tentativas por segundo numa RTX 4090, em medições publicadas por usuários). Com 10 placas e 10.000 iterações: 2 × 10⁷ senhas por segundo.

| Senha (sorteada, não escolhida) | Bits | Tempo para esgotar |
|---|---|---|
| 8 dígitos | 26,6 | 5 segundos |
| 8 letras minúsculas | 37,6 | 3 horas |
| 10 letras minúsculas | 47,0 | 82 dias |
| 4 palavras de uma lista de 7.776 | 51,7 | 6 anos |
| 12 letras minúsculas | 56,4 | 150 anos |
| 12 letras minúsculas e dígitos | 62,0 | 7.500 anos |
| 5 palavras de uma lista de 7.776 | 64,6 | 45 mil anos |
| 14 letras minúsculas | 65,8 | 100 mil anos |

O tempo médio é a metade. A tabela escala em linha reta: metade das iterações ou o dobro de placas corta os tempos pela metade.

**Recomendação: 14 letras minúsculas sorteadas** (ou 5 palavras sorteadas), geradas no gerenciador de senhas e guardadas nele. Só minúsculas porque é o que se digita mais rápido no teclado do PSP, sem trocar de modo. **Piso: 12 caracteres**, e a ferramenta do Mac recusa cifrar com menos. O piso vale para senha sorteada; uma frase escolhida de cabeça com 12 letras tem muito menos que 56 bits e cai em dicionário.

O app não impõe tamanho: aceita qualquer senha que confira com o arquivo.

## 5. Número de iterações

O número fica no cabeçalho do arquivo, não no programa: mudar o valor é cifrar de novo no Mac, sem recompilar.

**O que não se sabe:** quantas iterações por segundo o PSP faz. O binário é `-O0` e o SHA-1 em `-O0` é lento. Minha estimativa, sem medição, é algo entre 5 mil e 30 mil por segundo.

**Valor de partida: 10.000**, só para o primeiro teste.

**Medido em 29/11/2026: 10.000 iterações em 1,58 s**, cerca de 6.300 por segundo, dentro da estimativa. Para 2 s a conta dá 12.658; **valor final: 12.000** (1,9 s; 43.000 desde a v0.4.1, seção 11), que passou a ser o padrão da ferramenta. O teto de 200.000 fica como está: são 32 s no pior caso, com um arquivo adulterado. Com 12.000 em vez de 10.000, os tempos da tabela da seção 4 crescem 20% (12 minúsculas: 180 anos; 14: 120 mil anos). A diferença para os 10.000 é de um quarto de bit: o `.ENC` do primeiro teste pode ficar até a próxima vez que o arquivo for cifrado.

**Plano de medição (o Victor roda no aparelho):**
1. A tela de erro de senha mostra o custo da última tentativa: `10000 iterations, 2.31 s` (tempo medido com `sceKernelLibcGettimeofday` em volta da derivação). Fica no app de vez; não é compilação especial.
2. No Mac, o Victor cifra o `OTPAUTH_KEYS` com 10.000 iterações e põe o `.ENC` no cartão.
3. No PSP, abre o app e digita uma senha errada de uma letra (o custo é o mesmo de uma certa). Anota o tempo. Repete duas vezes.
4. Conta: `iterações = 10.000 × tempo desejado ÷ tempo medido`, arredondado para baixo ao milhar.
5. Cifra de novo com o valor final (`--iterations N --force`); o teto do app passa a 10 vezes esse valor, se os 200.000 atuais não servirem.

**Tempo desejado: 2 s** (proposta; decisão do Victor). Dobrar o tempo de espera dá 1 bit; uma letra a mais na senha dá 4,7. Não vale esperar muito.

Durante a derivação o app mostra "Unlocking..." e não responde: o HOME só sai quando ela termina.

**Se a medição der menos de ~3.000 por segundo**, reabrir a decisão: compilar só o `sha1.o` com `-O2` (o autoteste da RFC ao abrir cobre o cálculo dos códigos) ou subir o clock para 333 MHz durante a derivação. Nenhum dos dois entra agora: mexem no que está testado em troca de 1 a 2 bits.

## 6. Comportamento no app

**Ordem de leitura.**
1. Existe `ms0:/PSP/COMMON/OTPAUTH_KEYS.ENC`? O app usa só ele. O texto puro é ignorado, mesmo que exista e mesmo que o `.ENC` esteja inválido, a senha esteja errada ou o teclado seja cancelado. Não há volta automática para o texto puro. (Exceção conhecida, da revisão de segurança da v0.5.0: se o `.ENC` existe mas **não abre** no cartão, por exemplo sendo uma pasta ou com erro de leitura, `enc_load` devolve nada e o app o trata como inexistente e lê o texto puro. Não expõe nada que o texto puro já não exponha; a tela dirá "No keys found" se ele não existir.)
2. Não existe: lê `OTPAUTH_KEYS` exatamente como hoje, sem teclado e sem nada novo na tela.

**Fluxo com `.ENC`.**

| Situação | Tela (textos em inglês, como o resto do app) |
|---|---|
| `.ENC` com estrutura inválida | `Not a valid encrypted key file:` e o caminho do arquivo. O teclado não abre. |
| Ao abrir | Teclado do sistema, com a descrição `TOTP4PSP password`. |
| Teclado confirmado | `Unlocking...` durante a derivação. |
| MAC confere | A lista de sempre. O rodapé ganha `ENC` ao lado da versão, para saber de onde vieram as contas. |
| MAC não confere | Tela travada: `Locked`, em âmbar `Wrong password or damaged file`, a linha de custo (`10000 iterations, 2.31 s`) e `Press X or O to try again` (os dois botões servem, porque o de confirmar muda com a região do aparelho). |
| Teclado cancelado ou vazio | Tela travada: `Locked` e `Press X or O to enter the password`. |
| O teclado não inicia | Tela travada com `Keyboard failed: 0x…` e o código devolvido. |

**Novas tentativas:** sem limite e sem apagar nada. O app não grava no cartão, e quem ataca usa o arquivo copiado num computador, onde contador nenhum vale. Cada tentativa custa o tempo da derivação.

**A senha** é pedida toda vez que o app abre e não é guardada em lugar nenhum. O HOME sai do app em qualquer tela (durante a derivação, só ao fim dela).

**O que não muda:**
- Nenhuma escrita no cartão. O `.ENC` é aberto só para leitura.
- Formato do `OTPAUTH_KEYS`: intacto. O texto dentro do `.ENC` é um `OTPAUTH_KEYS` byte a byte e passa pelo mesmo leitor de linhas.
- Sem `.ENC`, o caminho do texto puro é o de hoje.
- Cálculo dos códigos, autoteste da RFC, fuso no cabeçalho, código seguinte, contagem de linhas ignoradas.
- O v0.0.1 e as versões 0.1.0 a 0.3.0 no cartão: abrem um nome de arquivo fixo e não enxergam o `.ENC`.

**Onde fica o código.** Em `totp.c` (compila também no Mac): PBKDF2, derivação das chaves, fluxo, MAC, comparação em tempo constante, conferência da estrutura e a leitura das linhas a partir de um buffer. Para não tocar no leitor que funciona, `readOTPFile` vira uma casca sobre uma função que recebe um `FILE *`, e o texto decifrado entra por `fmemopen` (existe no `stdio.h` e na `libc.a` do PSPDEV instalado, e no macOS). Em `main.c`: ler o arquivo para a memória, o diálogo do teclado, a conversão do texto, as telas e as mensagens.

## 7. Ferramenta do Mac

`tools/otpauth_enc.py`, ao lado do `tools/gen_digits.swift`. Python 3, só a biblioteca padrão (`hashlib`, `hmac`, `secrets`, `getpass`, `argparse`, `os`).

```
python3 tools/otpauth_enc.py encrypt ENTRADA SAIDA [--iterations N]
python3 tools/otpauth_enc.py verify  ARQUIVO.ENC
python3 tools/otpauth_enc.py decrypt ARQUIVO.ENC SAIDA
```

- **A senha** só entra por `getpass` (sem eco; duas vezes no `encrypt`). Nunca por argumento nem por variável de ambiente, que ficam no histórico do shell e na lista de processos.
- **A saída no terminal nunca tem segredo:** `encrypt` e `verify` imprimem só o número de linhas, as iterações, o tamanho e o SHA-256 do `.ENC`. `decrypt` grava num arquivo com permissão 600 e não imprime conteúdo. Não existe decifrar para a saída padrão.
- **Fora do repositório, por construção:** a ferramenta recusa `ENTRADA`, `SAIDA` ou `ARQUIVO.ENC` dentro do diretório do projeto. O uso normal é direto no cartão montado:

  ```
  python3 /caminho/do/totp4psp/tools/otpauth_enc.py encrypt /Volumes/CARTAO/PSP/COMMON/OTPAUTH_KEYS /Volumes/CARTAO/PSP/COMMON/OTPAUTH_KEYS.ENC
  ```

  (`CARTAO` é o nome do volume do cartão.) O segredo real não passa pelo diretório do projeto nem pelo terminal, e quem roda é o Victor.
- **Recusas no `encrypt`:** senha com menos de 12 ou mais de 64 caracteres, senha fora do ASCII imprimível, entrada maior que 65.536 bytes, saída que já existe (a menos de `--force`).
- **Gravação:** num arquivo temporário na mesma pasta e depois renomeado, para não deixar um `.ENC` pela metade.
- **Para acrescentar uma conta depois:** `decrypt` para uma pasta temporária no disco interno do Mac (cifrado pelo FileVault), editar, `encrypt` de volta para o cartão, apagar o temporário. O script que hoje acrescenta contas ao arquivo fica fora deste repositório e ganha esse passo em outra sessão.

Os testes importam as funções do módulo (com sal fixo, só lá); a linha de comando não tem como fixar o sal.

## 8. Plano de testes

### No Mac, em `python3 test/run.py` (grupo novo "Encrypted file", com ASan/UBSan)

Só a semente pública da RFC 6238. O `test/host.c` ganha dois modos: derivar (`--pbkdf2`, entradas em hexadecimal) e abrir um `.ENC` (`--enc`).

- **PBKDF2, vetores da RFC 6070:** 1, 2 e 4.096 iterações com 20 bytes; o de senha e sal com byte zero no meio; o de 25 bytes (confere os 20 primeiros, já que o app só gera um bloco). O de 16.777.216 iterações fica de fora pelo tempo. Mais alguns casos sorteados contra `hashlib.pbkdf2_hmac`, incluindo senha com mais de 64 bytes.
- **Ida e volta:** a ferramenta cifra um arquivo de exemplo (a semente da RFC com vários nomes, uma conta não suportada, linhas inválidas, CRLF); o app em C abre e imprime os mesmos nomes e códigos do caminho de texto puro. A ferramenta decifra e devolve os bytes originais.
- **Resposta conhecida:** um `.ENC` com senha, sal e iterações fixos tem SHA-256 fixo no teste. Pega mudança acidental de formato feita igual nos dois lados.
- **Senha errada:** resultado "MAC errado", nenhum nome ou código impresso.
- **Arquivo truncado:** todos os tamanhos de 0 até o tamanho inteiro menos 1. Abaixo de 48: "arquivo inválido"; acima: "MAC errado". Nunca "ok", nunca estouro de memória.
- **Um bit trocado em cada byte do arquivo**, campo por campo: assinatura e versão dão "arquivo inválido"; iterações dá "MAC errado" ou "arquivo inválido" (acima do teto), sem derivar um número enorme; sal, texto cifrado e MAC dão "MAC errado".
- **Bytes a mais no fim, arquivo vazio, texto puro de tamanho zero, arquivo acima do limite.**
- **Ferramenta:** recusa senha curta, senha fora do ASCII e caminho dentro do repositório; o `decrypt` não imprime nada na saída padrão; duas cifragens do mesmo arquivo com a mesma senha dão arquivos diferentes (sal novo).
- **Sem `.ENC`:** os grupos que já existem continuam passando sem mudança, que é a prova de que o caminho do texto puro não mudou.
- O modo `--expect v0.0.1` espera falha em todo o grupo novo, como já faz com o autoteste e o fuso.

### Prévia no PPSSPP (`sh test/preview.sh`)

`ENC=1 sh test/preview.sh`. Telas: travada com senha errada, "Unlocking...", lista destravada com `ENC` no rodapé. A senha vem fixa pela compilação de prévia.

### Só no PSP

- O teclado abre, aceita e cancela; convive com o laço de `sceGu` e com o intraFont (a lista depois do teclado tem que sair igual à de hoje).
- A memória reservada basta para o teclado (`PSP_HEAP_THRESHOLD_SIZE_KB`).
- O texto devolvido bate com o digitado: minúsculas, maiúsculas, dígitos, símbolos, espaço.
- O tempo da derivação (seção 5).
- X/O de confirmação conforme a região do aparelho; HOME com o teclado aberto e durante a derivação.
- Os códigos do `.ENC` batem com os da versão em texto puro e com o autenticador do celular.
- Leitura do `.ENC` no cartão de verdade.

O roteiro passo a passo desse teste vai junto com o EBOOT candidato.

## 9. Migração no cartão

Tudo no cartão é feito pelo Victor. Datas e versões são decisão dele.

**Fase A: agora, com o v0.0.1 ainda no cartão.** O texto puro fica onde está; nesta fase a cifragem ainda não protege nada, serve para testar.
1. Instalar o EBOOT candidato numa pasta nova (por exemplo `PSP/GAME/CAT_UTIL/TOTP4PSP_V5`). Nenhuma outra pasta muda.
2. Gerar a senha no gerenciador de senhas (seção 4) e guardá-la lá.
3. No Mac, com o cartão montado: `encrypt` do `OTPAUTH_KEYS` do cartão para `OTPAUTH_KEYS.ENC` na mesma pasta, com 10.000 iterações. Anotar o SHA-256 impresso.
4. No PSP: medir o tempo com uma senha errada (seção 5). De volta ao Mac, cifrar de novo com o valor final (`--force`).
5. Usar a versão nova por alguns dias. Conferir os códigos com a versão em texto puro e com o autenticador do celular.

O v0.0.1 e as outras versões não notam o arquivo novo.

**Fase B: por volta de 10/12/2026, quando o v0.0.1 sair.**

6. Remover a pasta do v0.0.1. As versões 0.1.0 a 0.3.0 também só leem texto puro; sem ele mostram "No keys found", sem desligar. Ficam ou saem, à escolha.
7. Confirmar que a versão nova abre o `.ENC` e que o autenticador do celular tem todas as contas.

**Fase C: eliminar o texto puro de verdade.** Apagar um arquivo em FAT só libera a entrada do diretório e os blocos; os dados continuam lá até serem sobrescritos, e versões antigas do arquivo (de cada vez que ele foi regravado) podem estar em outros blocos livres.

Caminho completo (recomendado; de quebra refaz o sistema de arquivos do cartão):

8. Copiar o cartão inteiro para o Mac e conferir a cópia.
9. Na cópia do Mac, apagar o `OTPAUTH_KEYS` em texto puro (o `.ENC` fica).
10. Sobrescrever o cartão inteiro com zeros (`diskutil zeroDisk` no dispositivo do cartão, conferindo duas vezes qual é o disco).
11. Formatar o cartão no próprio PSP.
12. Copiar tudo de volta. Abrir o app e conferir.

Caminho rápido (sem formatar):

8. Sobrescrever o conteúdo do `OTPAUTH_KEYS` no lugar com bytes quaisquer do mesmo tamanho, e só então apagar.
9. Encher o espaço livre com arquivos de zeros até o cartão lotar (no máximo 4 GB cada, limite do FAT32) e apagá-los. Isso cobre os blocos livres onde estiveram versões antigas.

Em qualquer dos dois:

13. **Cópias de segurança:** toda cópia antiga do cartão no Mac (e o que o Time Machine guardou dela) tem o texto puro. Apagar ou refazer.
14. **Limite honesto:** a memória flash remaneja blocos por conta própria; um bloco substituído pode guardar dados antigos fora do alcance de qualquer sobrescrita. Recuperar isso exige tirar o chip. Se o cartão já passou por mãos alheias com o texto puro dentro, o que resolve é trocar os segredos nos serviços.

Depois da fase C, o cartão só tem o `.ENC`. Para voltar atrás em qualquer momento antes dela, basta apagar o `.ENC`: o app volta ao texto puro.

## 10. Arquivos e estimativa

| Arquivo | Mudança | Linhas |
|---|---|---|
| `totp.c` | PBKDF2 com estados guardados, chaves, fluxo, MAC, comparação, conferência da estrutura, limpeza de memória, `readOTPFile` sobre `FILE *` | +185 |
| `totp.h` | Protótipos e constantes do formato | +25 |
| `main.c` | Leitura do `.ENC`, teclado no laço, conversão do texto, telas travada/destravando/erro, `ENC` no rodapé, limiar do heap, senha fixa na prévia, estado do `sceGu` reposto depois do teclado | +240 |
| `tools/otpauth_enc.py` | Novo: `encrypt`, `verify`, `decrypt` | 142 |
| `test/host.c` | Modos `--pbkdf2` e `--enc` | +34 |
| `test/run.py` | Grupos "Encrypted key file" e "Mac tool" | +154 |
| `test/preview.sh` | Gerar o `.ENC` da prévia (`ENC=1`) | +15 |
| `README.md` | Seção de uso (em inglês, como o resto) | +19 |
| `Makefile` | Nada: `-lpsputility` já está ligado | 0 |

Total implementado: cerca de 810 linhas em 8 arquivos (o desenho estimava 550 e as propostas, 350). A diferença está nos comentários, nas telas, no estado do `sceGu` reposto e nos testes de adulteração e da ferramenta.

O ramo foi posto sobre o `main` da v0.3.1 antes da implementação e, depois, sobre o da v0.3.2 (um conflito em `main.c`, nas variáveis do anel).

## Decisões para o Victor

1. Cripto: HMAC-SHA1 com as três mudanças da seção 3 (um bloco de PBKDF2 e chaves por rótulo; sem nonce separado; PBKDF2 com estados guardados), em vez de Monocypher.
2. Senha: só ASCII; piso de 12 caracteres na ferramenta; recomendação de 14 minúsculas sorteadas.
3. Tempo de espera ao destravar: 2 s.
4. Com `.ENC` presente, o texto puro é ignorado, sem volta automática; tentativas sem limite.
5. Reservar 4 MB de memória para o teclado (`PSP_HEAP_THRESHOLD_SIZE_KB`), a confirmar no aparelho.
6. Ferramenta em `tools/otpauth_enc.py`, recusando caminhos dentro do repositório.
7. Caminho de limpeza do cartão (completo ou rápido) na fase C.

## 11. v0.4.1 (29/11/2026)

Mudanças depois do lançamento da v0.4.0, testadas pelo Victor no PSP-3000 em 29/11/2026.

- **Travar de novo.** Com as contas destravadas, o triângulo trava, e a suspensão do PSP também. As contas são apagadas da memória (`totp_free` zera os segredos e, desde a v0.5.1, os nomes antes de liberar; o que sobra está na seção 12) e a senha é pedida de novo. A suspensão é percebida de dois jeitos independentes: o callback de energia do sistema (`scePowerRegisterCallback`, eventos de suspender e de voltar) e um salto de mais de 3 s no relógio entre dois quadros. O arquivo cifrado fica na memória como foi lido e a cada destravamento se decifra uma cópia, então o cartão não é lido de novo. Isto fecha o caso "PSP em suspensão com o app aberto" da seção 1; o PSP ligado, com o app aberto e destravado, continua fora.
- **Aviso de texto puro.** Enquanto `OTPAUTH_KEYS` existir ao lado do `.ENC`, o rodapé mostra "plain key file present" em âmbar: a proteção só existe depois da fase C da seção 9.
- **Derivação mais rápida.** Só o SHA-1 (`sha1.o`, `hmac_sha1.o`) passou a ser compilado com `-O2 -fno-strict-aliasing`; o resto continua em `-O0`. A derivação roda no clock máximo (`scePowerSetClockFrequency(333, 333, 166)`) e o clock anterior volta depois. O autoteste da RFC 6238 ao abrir cobre o SHA-1 otimizado. **Medido: 12.000 iterações em 0,53 s a 334 MHz**, cerca de 22.600 por segundo, 3,6 vezes a v0.4.0 (6.300 por segundo). Para 1,9 s a conta dá 43.019; **padrão novo da ferramenta: 43.000**. A tela de senha errada mostra o clock junto do tempo. A v0.4.0 abre um arquivo de 43.000 iterações em cerca de 7 s; o teto de 200.000 leva cerca de 9 s na v0.4.1.
- **`otpauth_enc.py add`.** Acrescenta uma linha `otpauth://totp/` a um `.ENC` sem gravar texto puro no disco: decifra na memória, pede a linha sem eco, recusa linha repetida ou que o PSP não leria, e grava com sal novo, mesma senha e mesmo número de iterações. Substitui, para acrescentar, o caminho `decrypt`, editar, `encrypt` da seção 7.

## 12. v0.5.1: memória limpa depois de travar (29/11/2026)

A v0.4.1 apagava a lista de contas ao travar (`totp_free`), mas o cálculo de cada código deixava restos do segredo na pilha. A v0.5.1 fecha o que o programa alcança:

- O HMAC-SHA1 do código TOTP passou a usar o `hmacKey`/`hmacRun` deste arquivo (os mesmos do PBKDF2), que zeram os blocos de chave que fazem. O `hmac_sha1.c` do submódulo, que não zerava o `buf` com o segredo, saiu do build; do submódulo fica só o `sha1.c`, cujo `SHA1_Final` zera o próprio contexto.
- `sha2.c`: o HMAC zera `k`, `pad` e `inner`; o SHA-256 e o SHA-512 zeram a tabela de palavras `w`, as variáveis de trabalho e o estado `h`.
- `readOTPStream` zera o `buffer[2048]` da última linha lida, que tem o segredo em Base32.
- `calcToken` zera a saída do HMAC.

O que continua fora do alcance do programa: cópias que as bibliotecas do PSP guardam (teclado do sistema, `stdio`), e o resto de pilha de funções do sistema. Resto de pilha não se prova no Mac; vale a leitura, e a revisão de segurança independente (sessão `totp4psp-revisao`) olha isso.

Também mudou o código do cálculo: `calcToken` e `mod_hotp` deixaram de ser públicos (só `totp_at`, que confere `totp_supported`, está em `totp.h`), e `parseByte` só aceita número inteiro (`digits=8x` deixou de valer 8).

### O que a revisão de segurança independente achou (29/11/2026) e o que a v0.5.1 fez

Uma sessão que não escreveu o código leu a v0.5.0 (nota `totp4psp-revisao-seguranca.md`, 11 achados confirmados e 4 suspeitas). A construção criptográfica passou: PBKDF2, chaves por rótulo, fluxo em contador, MAC antes de decifrar, comparação em tempo constante e a máquina de estados da trava (nenhum caminho mostra contas do `.ENC` sem senha). O que a revisão derrubou foram afirmações exageradas, e a v0.5.1 corrige as que o código alcança:

- **Texto decifrado no heap liberado** (achado 2): o `fmemopen` da newlib copia o texto para um buffer de 1 KB do heap que o `fclose` libera sem zerar. `readOTPText` agora desliga o buffer (`setvbuf(_IONBF)`). Pelo ELF e pelo código da biblioteca; não medido num PSP.
- **Nomes, rótulo e códigos** (achado 4): `totp_free` zera nome, emissor e algoritmo, e o app zera `label`, `nextCode` e `codes` ao travar.
- **Pilha** (S1 e S3): `totp_wipe_stack()` zera 4 KB abaixo do chamador depois da derivação, ao travar e ao sair pelo HOME; é mais fundo que qualquer cadeia de cálculo (a maior, SHA-512, usa cerca de 1,7 KB). O app também chama `totp_free` ao sair.
- **Senha parcial** (achado 7): `oskText` zera o buffer quando a senha tem caractere que nenhuma senha tem.
- **Arquivo plantado** (achados 3 e 5): nome ou emissor com mais de 128 bytes (`TOTP_NAME_MAX`) faz a linha ser pulada e contada, porque o desenho escreve 96 bytes por caractere numa lista de 1 MB fixos; byte que não é UTF-8 bem formado vira `?`, porque o intraFont lê além do fim com uma sequência cortada. Os dois ficam na parte que os testes do host não compilam; as regras estão em `totp.c` e são testadas.
- **Ferramenta** (achados 8, 9 e 10): temporário de nome aleatório criado só para o dono (`mkstemp`) e `fsync` antes do `os.replace`; recusa de pastas por identidade (`samefile`) em todos os níveis, não por nome; `add` lê a linha como o PSP lê (primeiro `?`, última `secret=`, ao menos 2 caracteres, nomes até 128 bytes).
- **README** (achado 1): o caminho "Quick" mandava apagar e encher o cartão, mas o Finder move o arquivo apagado para `.Trashes` no próprio cartão; o texto agora manda apagar de verdade e lembra que o aviso do rodapé só vê o nome `OTPAUTH_KEYS`.

**Ficou para depois** (decisão de não pôr numa versão ainda sem teste no aparelho, ou de custo baixo e risco só de negação de serviço):
- Achado 6: tratar `.ENC` que existe e não abre como inválido, não como ausente (`sceIoGetstat` no `main.c`).
- Achado 11: conferir os `malloc`/`calloc` do leitor de linhas e limitar o número de contas do texto puro.
- S2: suspender com o teclado aberto deixa na tela o que já foi digitado; precisa ser visto no PSP antes de mexer no fluxo do teclado.
- S4: o teclado do sistema guarda a própria cópia da senha; sem correção possível no app, só esta frase.
- Medir no PSP (despejo de memória) o que realmente sobra no heap e na pilha depois de travar.
