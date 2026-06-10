# AES-128 — Implementação Manual em C#

Implementação didática do algoritmo **Advanced Encryption Standard (AES-128)** sem uso de bibliotecas criptográficas externas, desenvolvida como trabalho acadêmico para a disciplina de Segurança da Informação.

## Membros

| Nome | 
|---|
| Pedro Rafael |
| Leonardo Dal'Olmo |
| Marlon Moser |

---

## Sumário

1. [Visão Geral](#visão-geral)
2. [Estrutura do Projeto](#estrutura-do-projeto)
3. [Fundamentos Matemáticos](#fundamentos-matemáticos)
4. [Arquitetura e Funcionamento](#arquitetura-e-funcionamento)
   - [AesTables.cs](#aestablescs)
   - [AesCore.cs](#aescorecs)
   - [AesModes.cs](#aesmodescs)
   - [Program.cs](#programcs)
5. [Key Schedule — Expansão de Chave](#key-schedule--expansão-de-chave)
6. [Operações sobre o Estado](#operações-sobre-o-estado)
7. [Cifragem e Decifragem de um Bloco](#cifragem-e-decifragem-de-um-bloco)
8. [Modos de Operação](#modos-de-operação)
9. [Padding PKCS#7](#padding-pkcs7)
10. [Como Compilar e Executar](#como-compilar-e-executar)
11. [Exemplo de Uso](#exemplo-de-uso)

---

## Visão Geral

O AES é um cifrador de bloco simétrico padronizado pelo NIST em 2001 (FIPS PUB 197). Nesta implementação:

- **Tamanho do bloco:** 128 bits (16 bytes)
- **Tamanho da chave:** 128 bits (16 bytes) — AES-128
- **Número de rounds:** 10
- **Modos suportados:** ECB (*Electronic Codebook*) e CBC (*Cipher Block Chaining*)
- **Plataforma:** .NET 10 (C#)
- **Entrada/saída:** arquivos binários arbitrários

---

## Estrutura do Projeto

```
AES/
├── AES.csproj          # Configuração do projeto .NET 10
├── files.sln           # Solução Visual Studio
├── Program.cs          # Ponto de entrada — interface de linha de comando
├── AesCore.cs          # Núcleo do algoritmo: Key Schedule, operações de estado, cifra/decifra de bloco
├── AesModes.cs         # Modos de operação (ECB e CBC) e padding PKCS#7
└── AesTables.cs        # Tabelas de lookup: SBox, InvSBox, L, E e Rcon
```

### Responsabilidade de cada arquivo

| Arquivo | Responsabilidade |
|---|---|
| `AesTables.cs` | Constantes pré-computadas usadas em todo o algoritmo |
| `AesCore.cs` | Lógica central: expansão de chave, 4 transformações do estado, cifra/decifra |
| `AesModes.cs` | Aplicação do núcleo sobre múltiplos blocos com ECB ou CBC; padding |
| `Program.cs` | Interface CLI: leitura de parâmetros, leitura de arquivo, invocação do modo escolhido |

---

## Fundamentos Matemáticos

O AES opera no **corpo de Galois GF(2⁸)**, onde cada byte representa um polinômio de grau ≤ 7 com coeficientes em {0, 1}.

### Adição em GF(2⁸)

A adição é feita bit a bit sem carry — equivalente à operação XOR:

```
a ⊕ b  ≡  a XOR b
```

### Multiplicação em GF(2⁸)

A multiplicação usa o polinômio irredutível `x⁸ + x⁴ + x³ + x + 1` (0x11B) como módulo. Para evitar a multiplicação "na mão", o projeto utiliza **tabelas de logaritmo e exponencial discretos**:

```
GFMul(a, b) = E[ (L[a] + L[b]) mod 255 ]
```

Onde `L[]` é a tabela de logaritmos e `E[]` é a tabela de exponenciais (antilogaritmos) em GF(2⁸), ambas definidas em `AesTables.cs`. O caso especial `a = 0` ou `b = 0` retorna 0 diretamente, pois não possui logaritmo definido.

---

## Arquitetura e Funcionamento

### AesTables.cs

Define todas as constantes do algoritmo como arrays estáticos somente-leitura:

**`SBox[256]`** — Caixa de substituição não-linear. Para cada byte de entrada, retorna um byte de saída obtido pela inversa multiplicativa em GF(2⁸) seguida de uma transformação afim. Provê confusão ao cifrado.

**`InvSBox[256]`** — Inversa da SBox, utilizada na decifragem.

**`L[256]` e `E[256]`** — Tabelas de logaritmo e exponencial discretos em GF(2⁸), usadas por `GFMul` para realizar multiplicações no corpo de forma eficiente.

**`Rcon[11]`** — Constantes de round para o Key Schedule. São potências de 2 em GF(2⁸): `{0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}`.

**`GFMul(byte a, byte b)`** — Realiza a multiplicação de dois bytes no corpo GF(2⁸) via as tabelas L e E.

---

### AesCore.cs

Contém toda a lógica do algoritmo, organizada em três camadas:

#### 1. Representação do estado

O AES opera sobre um **estado** — uma matriz 4×4 de bytes indexada como `state[linha][coluna]`. A conversão entre array de 16 bytes e a matriz segue a ordem de coluna maior (column-major):

```
Byte[i]  →  state[ i % 4 ][ i / 4 ]
```

- `ToState(byte[] block)` — converte 16 bytes para a matriz 4×4
- `FromState(byte[,] s)` — serializa a matriz de volta para 16 bytes

#### 2. Key Schedule

#### 3. Quatro transformações do estado

#### 4. Cifra e decifra de bloco

---

## Key Schedule — Expansão de Chave

`ExpandKey(byte[] key)` transforma a chave de 128 bits em **11 subchaves** de 128 bits cada (uma por round, incluindo o round inicial).

O processo opera sobre 44 palavras de 4 bytes (`w[0..43]`):

1. As 4 primeiras palavras (`w[0..3]`) são copiadas diretamente da chave original.
2. Para `i` de 4 a 43:
   - Se `i % 4 == 0`, aplica a transformação especial:
     ```
     temp = XorWord( SubWord( RotWord(w[i-1]) ), Rcon[i/4] )
     ```
   - Caso contrário: `temp = w[i-1]`
   - `w[i] = XorWord(w[i-4], temp)`

As funções auxiliares são:

| Função | Descrição |
|---|---|
| `RotWord(w)` | Rotação cíclica de 1 byte à esquerda: `[a,b,c,d] → [b,c,d,a]` |
| `SubWord(w)` | Aplica a SBox em cada byte da palavra |
| `XorWord(a, b)` | XOR byte a byte entre duas palavras de 4 bytes |

As 44 palavras são então agrupadas em 11 subchaves de 16 bytes: `roundKeys[r]` contém `w[4r .. 4r+3]`.

---

## Operações sobre o Estado

### AddRoundKey

XOR byte a byte entre o estado e a subchave do round atual. É a única operação que incorpora a chave diretamente no estado.

```
state[r][c] ^= roundKey[c * 4 + r]
```

### SubBytes / InvSubBytes

Substituição não-linear — cada byte do estado é substituído pelo valor correspondente na SBox (cifragem) ou InvSBox (decifragem). Garante a **confusão** do cifrador.

### ShiftRows / InvShiftRows

Permutação dentro de cada linha da matriz:

- Linha 0: sem rotação
- Linha 1: rotação de 1 posição à esquerda (cifragem) / direita (decifragem)
- Linha 2: rotação de 2 posições
- Linha 3: rotação de 3 posições

Garante a **difusão** entre colunas.

### MixColumns / InvMixColumns

Multiplicação matricial de cada coluna do estado por uma matriz fixa em GF(2⁸). Para a cifragem, a matriz é:

```
| 02  03  01  01 |
| 01  02  03  01 |
| 01  01  02  03 |
| 03  01  01  02 |
```

Para cada coluna `[s0, s1, s2, s3]`, o resultado é:
```
s0' = GFMul(0x02,s0) ⊕ GFMul(0x03,s1) ⊕ s2 ⊕ s3
s1' = s0 ⊕ GFMul(0x02,s1) ⊕ GFMul(0x03,s2) ⊕ s3
s2' = s0 ⊕ s1 ⊕ GFMul(0x02,s2) ⊕ GFMul(0x03,s3)
s3' = GFMul(0x03,s0) ⊕ s1 ⊕ s2 ⊕ GFMul(0x02,s3)
```

A decifragem usa a matriz inversa com coeficientes `0x0e`, `0x0b`, `0x0d` e `0x09`.

Esta é a operação de maior custo computacional do AES; toda a multiplicação é delegada a `GFMul`.

---

## Cifragem e Decifragem de um Bloco

### EncryptBlock

```
1. AddRoundKey(roundKeys[0])          ← round inicial
2. Para round = 1 a 9:
      SubBytes
      ShiftRows
      MixColumns
      AddRoundKey(roundKeys[round])
3. SubBytes                           ← round final (sem MixColumns)
   ShiftRows
   AddRoundKey(roundKeys[10])
```

### DecryptBlock

A decifragem percorre os rounds em ordem inversa, com as operações invertidas:

```
1. AddRoundKey(roundKeys[10])         ← começa do round 10
2. Para round = 9 a 1:
      InvShiftRows
      InvSubBytes
      AddRoundKey(roundKeys[round])
      InvMixColumns
3. InvShiftRows                       ← round final inverso (sem InvMixColumns)
   InvSubBytes
   AddRoundKey(roundKeys[0])
```

---

## Modos de Operação

### ECB — Electronic Codebook

Cada bloco de 16 bytes é cifrado **independentemente** com a mesma chave.

```
Cifragem:  C_i = Encrypt(P_i, K)
Decifragem: P_i = Decrypt(C_i, K)
```

**Propriedade importante:** blocos de plaintext idênticos produzem blocos de ciphertext idênticos, o que pode revelar padrões nos dados. É o modo mais simples, porém o menos seguro para dados com padrões repetidos.

### CBC — Cipher Block Chaining

Cada bloco de plaintext sofre XOR com o bloco cifrado anterior antes da cifragem. O primeiro bloco usa o **IV** (Initialization Vector) no lugar do bloco anterior.

```
Cifragem:  C_i = Encrypt(P_i ⊕ C_{i-1}, K)    (C_0 = IV)
Decifragem: P_i = Decrypt(C_i, K) ⊕ C_{i-1}   (C_0 = IV)
```

O CBC elimina o padrão do ECB e é mais seguro para dados com blocos repetidos, desde que o IV seja único e imprevisível para cada sessão.

---

## Padding PKCS#7

O AES opera sobre blocos exatos de 16 bytes. Para dados cujo tamanho não seja múltiplo de 16, é aplicado padding PKCS#7:

**Adição (`AddPkcs7`):** calcula `padLen = 16 - (len % 16)` e preenche os bytes finais com o valor `padLen`. Se o dado já for múltiplo de 16, adiciona um bloco inteiro de valor `0x10` (16).

```
Exemplo: dados de 13 bytes → 3 bytes de padding com valor 0x03
[...dados...] [03 03 03]
```

**Remoção (`RemovePkcs7`):** lê o último byte para saber quantos bytes remover. Valida que o valor esteja entre 1 e 16; lança exceção em caso de padding inválido.

---

## Como Compilar e Executar

### Pré-requisitos

- [.NET SDK 10.0](https://dotnet.microsoft.com/) ou superior

### Compilar

```bash
cd AES
dotnet build
```

### Executar

```bash
dotnet run
```

Ou diretamente pelo executável gerado:

```bash
./bin/Debug/net10.0/AES
```

---

## Exemplo de Uso

Ao executar, o programa solicita os parâmetros interativamente:

```
=== AES-128 Cifragem/Decifragem ===

Operação:
  1 - Cifrar
  2 - Decifrar
Escolha: 1

Arquivo de entrada: plaintext.txt
Arquivo de saída: encrypted.bin

Chave (16 valores decimais separados por vírgula): 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15

Modo:
  1 - ECB
  2 - CBC
Escolha: 2

IV (16 valores decimais separados por vírgula): 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0

Concluído. Arquivo salvo em: encrypted.bin
```

Para decifrar, basta selecionar a operação `2` com os mesmos parâmetros de chave, modo e IV.

---

## Observações de Segurança

Esta implementação tem fins **exclusivamente didáticos**. Para uso em produção, recomenda-se utilizar bibliotecas criptográficas auditadas como `System.Security.Cryptography` do .NET, que implementam proteções contra ataques de canal lateral (timing attacks, cache attacks) não contempladas aqui.
