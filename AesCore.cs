namespace AES; // mesmo namespace das outras classes do projeto

static class AesCore // classe estática: todas as funções são chamadas diretamente, sem instanciar objetos
{
    // O estado AES é uma matriz 4×4 de bytes — state[linha][coluna]
    // Os 16 bytes de um bloco são distribuídos na matriz por COLUNA (column-major):
    //   byte[0]→[0,0]  byte[4]→[0,1]  byte[8]→[0,2]  byte[12]→[0,3]
    //   byte[1]→[1,0]  byte[5]→[1,1]  byte[9]→[1,2]  byte[13]→[1,3]
    //   byte[2]→[2,0]  byte[6]→[2,1]  byte[10]→[2,2] byte[14]→[2,3]
    //   byte[3]→[3,0]  byte[7]→[3,1]  byte[11]→[3,2] byte[15]→[3,3]

    // ═══════════════════════════════════════════════════════════════════
    // KEY SCHEDULE — EXPANSÃO DE CHAVE
    // ═══════════════════════════════════════════════════════════════════

    // Recebe a chave de 16 bytes e produz 11 subchaves de 16 bytes cada
    // (1 para o round inicial + 1 para cada um dos 10 rounds de cifragem)
    public static byte[][] ExpandKey(byte[] key)
    {
        var w = new byte[44][];                                  // reserva 44 "palavras" de 4 bytes (44 × 4 = 176 bytes = 11 subchaves)
        for (int i = 0; i < 44; i++) w[i] = new byte[4];       // inicializa cada palavra como um array de 4 bytes zerados

        for (int i = 0; i < 4; i++)                             // copia as 4 primeiras palavras diretamente da chave original
            Array.Copy(key, i * 4, w[i], 0, 4);                // w[0]=bytes 0–3, w[1]=bytes 4–7, w[2]=bytes 8–11, w[3]=bytes 12–15

        for (int i = 4; i < 44; i++)                            // gera as 40 palavras restantes (rounds 1 a 10)
        {
            byte[] temp = (byte[])w[i - 1].Clone();             // começa com uma cópia da palavra anterior; Clone() evita alterar w[i-1]

            if (i % 4 == 0)                                     // a cada 4 palavras (início de nova subchave), aplica transformação especial
                temp = XorWord(                                  // XOR entre o resultado de SubWord+RotWord e a constante de round
                    SubWord(RotWord(temp)),                      // rotaciona e depois substitui pela SBox
                    new byte[] { AesTables.Rcon[i / 4], 0, 0, 0 }); // Rcon só afeta o primeiro byte da palavra

            w[i] = XorWord(w[i - 4], temp);                    // a nova palavra é o XOR da palavra 4 posições atrás com temp
        }

        var roundKeys = new byte[11][];                         // agrupa as 44 palavras em 11 subchaves de 16 bytes
        for (int r = 0; r < 11; r++)                            // para cada um dos 11 rounds (0 a 10)
        {
            roundKeys[r] = new byte[16];                        // cada subchave tem 16 bytes (4 palavras × 4 bytes)
            for (int j = 0; j < 4; j++)                        // para cada uma das 4 palavras da subchave
                Array.Copy(w[r * 4 + j], 0, roundKeys[r], j * 4, 4); // copia palavra j para os bytes j*4 até j*4+3 da subchave
        }
        return roundKeys;                                        // retorna as 11 subchaves prontas para uso na cifragem
    }

    // Rotaciona 1 posição à esquerda: [a, b, c, d] → [b, c, d, a]
    // Mistura os bytes antes da SBox para que a substituição afete posições diferentes
    static byte[] RotWord(byte[] w) => [w[1], w[2], w[3], w[0]]; // o primeiro byte vai para o fim; os demais avançam uma posição

    // Aplica a SBox em cada um dos 4 bytes da palavra
    // Introduz não-linearidade no Key Schedule — sem isso, as subchaves teriam relação linear entre si
    static byte[] SubWord(byte[] w) => [AesTables.SBox[w[0]], AesTables.SBox[w[1]], AesTables.SBox[w[2]], AesTables.SBox[w[3]]];

    // XOR byte a byte entre duas palavras de 4 bytes
    // (byte) é necessário porque o operador ^ em C# retorna int — precisa truncar para 8 bits
    static byte[] XorWord(byte[] a, byte[] b) => [
        (byte)(a[0] ^ b[0]), (byte)(a[1] ^ b[1]), // XOR do byte 0 e do byte 1
        (byte)(a[2] ^ b[2]), (byte)(a[3] ^ b[3])  // XOR do byte 2 e do byte 3
    ];

    // ═══════════════════════════════════════════════════════════════════
    // CONVERSÃO DO ESTADO
    // ═══════════════════════════════════════════════════════════════════

    // Converte 16 bytes lineares para a matriz estado 4×4 em ordem column-major
    static byte[,] ToState(byte[] block)
    {
        var s = new byte[4, 4];                  // cria a matriz 4 linhas × 4 colunas zerada
        for (int c = 0; c < 4; c++)             // percorre as 4 colunas
            for (int r = 0; r < 4; r++)         // percorre as 4 linhas de cada coluna
                s[r, c] = block[c * 4 + r];     // byte na posição c*4+r do array vai para linha r, coluna c da matriz
        return s;                                // retorna a matriz preenchida
    }

    // Serializa a matriz estado 4×4 de volta para um array de 16 bytes em ordem column-major
    static byte[] FromState(byte[,] s)
    {
        var b = new byte[16];                    // cria o array de 16 bytes zerado
        for (int c = 0; c < 4; c++)             // percorre as 4 colunas
            for (int r = 0; r < 4; r++)         // percorre as 4 linhas de cada coluna
                b[c * 4 + r] = s[r, c];         // byte da linha r, coluna c vai para a posição c*4+r do array
        return b;                                // retorna os 16 bytes na ordem correta
    }

    // ═══════════════════════════════════════════════════════════════════
    // AS 4 TRANSFORMAÇÕES DO ESTADO
    // ═══════════════════════════════════════════════════════════════════

    // ── AddRoundKey ──────────────────────────────────────────────────
    // Única operação que incorpora a chave no estado.
    // XOR byte a byte entre o estado e a subchave do round atual.
    // É reversível: aplicar o mesmo XOR duas vezes com a mesma chave recupera o original.
    static void AddRoundKey(byte[,] s, byte[] roundKey)
    {
        for (int c = 0; c < 4; c++)             // percorre as 4 colunas
            for (int r = 0; r < 4; r++)         // percorre as 4 linhas de cada coluna
                s[r, c] ^= roundKey[c * 4 + r]; // aplica XOR do byte do estado com o byte correspondente da subchave
    }

    // ── SubBytes ─────────────────────────────────────────────────────
    // Substituição não-linear: substitui cada byte do estado pelo valor na SBox.
    // Opera byte a byte, de forma independente.
    // Objetivo: CONFUSÃO — torna a relação entre a chave e o texto cifrado não-linear.
    static void SubBytes(byte[,] s)
    {
        for (int r = 0; r < 4; r++)             // percorre as 4 linhas
            for (int c = 0; c < 4; c++)         // percorre as 4 colunas de cada linha
                s[r, c] = AesTables.SBox[s[r, c]]; // substitui o byte atual pelo valor da SBox no índice correspondente
    }

    // ── InvSubBytes ──────────────────────────────────────────────────
    // Inverso exato do SubBytes — usa a InvSBox para desfazer a substituição.
    // Se SubBytes(x) = y, então InvSubBytes(y) = x.
    static void InvSubBytes(byte[,] s)
    {
        for (int r = 0; r < 4; r++)             // percorre as 4 linhas
            for (int c = 0; c < 4; c++)         // percorre as 4 colunas de cada linha
                s[r, c] = AesTables.InvSBox[s[r, c]]; // substitui o byte atual pelo valor da InvSBox no índice correspondente
    }

    // ── ShiftRows ────────────────────────────────────────────────────
    // Rotaciona cada linha i do estado i posições para a ESQUERDA.
    // Linha 0: sem rotação | Linha 1: 1 pos | Linha 2: 2 pos | Linha 3: 3 pos.
    // Objetivo: DIFUSÃO — redistribui bytes entre colunas para que MixColumns
    //           misture bytes de origens diferentes.
    static void ShiftRows(byte[,] s)
    {
        for (int r = 1; r < 4; r++)             // começa na linha 1 (linha 0 não é rotacionada)
        {
            byte[] row = [s[r, 0], s[r, 1], s[r, 2], s[r, 3]]; // salva a linha original antes de modificar
            for (int c = 0; c < 4; c++)         // reconstrói a linha com rotação
                s[r, c] = row[(c + r) % 4];     // posição c recebe o elemento (c + r) mod 4 do original — rotação à esquerda de r posições
        }
    }

    // ── InvShiftRows ─────────────────────────────────────────────────
    // Rotaciona cada linha i do estado i posições para a DIREITA — desfaz ShiftRows.
    static void InvShiftRows(byte[,] s)
    {
        for (int r = 1; r < 4; r++)             // começa na linha 1 (linha 0 não é rotacionada)
        {
            byte[] row = [s[r, 0], s[r, 1], s[r, 2], s[r, 3]]; // salva a linha original antes de modificar
            for (int c = 0; c < 4; c++)         // reconstrói a linha com rotação inversa
                s[r, c] = row[(c - r + 4) % 4]; // o +4 evita índice negativo antes do módulo; rotação à direita de r posições
        }
    }

    // ── MixColumns ───────────────────────────────────────────────────
    // Multiplica cada coluna do estado por uma matriz fixa em GF(2⁸).
    // Cada byte de saída depende dos 4 bytes de entrada da mesma coluna.
    // Objetivo: DIFUSÃO máxima — garante que 1 byte alterado afete toda a coluna.
    // É a operação matematicamente mais custosa do AES.
    static void MixColumns(byte[,] s)
    {
        for (int c = 0; c < 4; c++)                                                    // processa cada uma das 4 colunas
        {
            byte s0 = s[0, c], s1 = s[1, c], s2 = s[2, c], s3 = s[3, c];             // salva os 4 bytes originais antes de qualquer modificação

            // Multiplicação matricial em GF(2⁸) pela matriz:  | 2 3 1 1 |
            //                                                  | 1 2 3 1 |
            //                                                  | 1 1 2 3 |
            //                                                  | 3 1 1 2 |
            // Adição em GF(2⁸) = XOR; multiplicação via GFMul (tabelas L e E)
            s[0, c] = (byte)(AesTables.GFMul(0x02, s0) ^ AesTables.GFMul(0x03, s1) ^ s2                          ^ s3);                         // nova linha 0: 2·s0 ⊕ 3·s1 ⊕ s2 ⊕ s3
            s[1, c] = (byte)(s0                         ^ AesTables.GFMul(0x02, s1) ^ AesTables.GFMul(0x03, s2)  ^ s3);                         // nova linha 1: s0 ⊕ 2·s1 ⊕ 3·s2 ⊕ s3
            s[2, c] = (byte)(s0                         ^ s1                         ^ AesTables.GFMul(0x02, s2)  ^ AesTables.GFMul(0x03, s3)); // nova linha 2: s0 ⊕ s1 ⊕ 2·s2 ⊕ 3·s3
            s[3, c] = (byte)(AesTables.GFMul(0x03, s0) ^ s1                         ^ s2                          ^ AesTables.GFMul(0x02, s3)); // nova linha 3: 3·s0 ⊕ s1 ⊕ s2 ⊕ 2·s3
        }
    }

    // ── InvMixColumns ────────────────────────────────────────────────
    // Multiplica cada coluna pela MATRIZ INVERSA em GF(2⁸) — desfaz MixColumns.
    // Coeficientes inversos: 0x0e, 0x0b, 0x0d, 0x09
    // M_inv × M = Identidade em GF(2⁸), garantindo que InvMixColumns(MixColumns(c)) = c.
    static void InvMixColumns(byte[,] s)
    {
        for (int c = 0; c < 4; c++)                                                                                                                                                    // processa cada uma das 4 colunas
        {
            byte s0 = s[0, c], s1 = s[1, c], s2 = s[2, c], s3 = s[3, c];                                                                                                             // salva os 4 bytes originais antes de qualquer modificação

            // Multiplicação pela matriz inversa: | 0e 0b 0d 09 |
            //                                    | 09 0e 0b 0d |
            //                                    | 0d 09 0e 0b |
            //                                    | 0b 0d 09 0e |
            s[0, c] = (byte)(AesTables.GFMul(0x0e, s0) ^ AesTables.GFMul(0x0b, s1) ^ AesTables.GFMul(0x0d, s2) ^ AesTables.GFMul(0x09, s3)); // nova linha 0: 0e·s0 ⊕ 0b·s1 ⊕ 0d·s2 ⊕ 09·s3
            s[1, c] = (byte)(AesTables.GFMul(0x09, s0) ^ AesTables.GFMul(0x0e, s1) ^ AesTables.GFMul(0x0b, s2) ^ AesTables.GFMul(0x0d, s3)); // nova linha 1: 09·s0 ⊕ 0e·s1 ⊕ 0b·s2 ⊕ 0d·s3
            s[2, c] = (byte)(AesTables.GFMul(0x0d, s0) ^ AesTables.GFMul(0x09, s1) ^ AesTables.GFMul(0x0e, s2) ^ AesTables.GFMul(0x0b, s3)); // nova linha 2: 0d·s0 ⊕ 09·s1 ⊕ 0e·s2 ⊕ 0b·s3
            s[3, c] = (byte)(AesTables.GFMul(0x0b, s0) ^ AesTables.GFMul(0x0d, s1) ^ AesTables.GFMul(0x09, s2) ^ AesTables.GFMul(0x0e, s3)); // nova linha 3: 0b·s0 ⊕ 0d·s1 ⊕ 09·s2 ⊕ 0e·s3
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // CIFRAGEM DE UM BLOCO — EncryptBlock
    // ═══════════════════════════════════════════════════════════════════

    // Cifra exatamente 16 bytes (1 bloco) com AES-128.
    // Sequência: AddRoundKey inicial → 9 rounds completos → round final (sem MixColumns).
    public static byte[] EncryptBlock(byte[] block, byte[][] roundKeys)
    {
        var s = ToState(block);                  // converte os 16 bytes em matriz estado 4×4

        AddRoundKey(s, roundKeys[0]);            // round 0 (inicial): apenas injeta a subchave — sem SubBytes, ShiftRows ou MixColumns

        for (int round = 1; round <= 9; round++) // rounds 1 a 9: cada round aplica as 4 operações na ordem exata do padrão AES
        {
            SubBytes(s);                         // substituição não-linear byte a byte via SBox (confusão)
            ShiftRows(s);                        // rotaciona as linhas — prepara bytes de colunas diferentes para o MixColumns
            MixColumns(s);                       // multiplicação matricial em GF(2⁸) — difusão máxima dentro de cada coluna
            AddRoundKey(s, roundKeys[round]);    // injeta a subchave do round atual via XOR
        }

        // round 10 (final): igual aos anteriores, mas SEM MixColumns
        // omitir MixColumns no último round é parte do padrão — facilita a decifragem sem perda de segurança
        SubBytes(s);                             // última substituição não-linear
        ShiftRows(s);                            // última rotação de linhas
        AddRoundKey(s, roundKeys[10]);           // injeta a subchave do round final (subchave 10)

        return FromState(s);                     // serializa a matriz de volta para 16 bytes — este é o bloco cifrado
    }

    // ═══════════════════════════════════════════════════════════════════
    // DECIFRAGEM DE UM BLOCO — DecryptBlock
    // ═══════════════════════════════════════════════════════════════════

    // Decifra exatamente 16 bytes (1 bloco) com AES-128.
    // Percorre os rounds em ordem INVERSA com as operações invertidas e reordenadas.
    public static byte[] DecryptBlock(byte[] block, byte[][] roundKeys)
    {
        var s = ToState(block);                  // converte os 16 bytes cifrados em matriz estado 4×4

        AddRoundKey(s, roundKeys[10]);           // desfaz o último AddRoundKey da cifragem — começa sempre pelo round 10

        for (int round = 9; round >= 1; round--) // percorre os rounds de 9 até 1 em ordem inversa
        {
            InvShiftRows(s);                     // desfaz ShiftRows — rotaciona as linhas para a direita
            InvSubBytes(s);                      // desfaz SubBytes — usa a InvSBox para reverter cada byte
            AddRoundKey(s, roundKeys[round]);    // desfaz AddRoundKey do round — XOR com a mesma subchave reverte o efeito
            InvMixColumns(s);                    // desfaz MixColumns — multiplica pela matriz inversa em GF(2⁸)
        }

        // round 0 inverso (final da decifragem): sem InvMixColumns
        // corresponde ao round 0 da cifragem que também não tinha MixColumns
        InvShiftRows(s);                         // desfaz o ShiftRows do round 1 original
        InvSubBytes(s);                          // desfaz o SubBytes do round 1 original
        AddRoundKey(s, roundKeys[0]);            // desfaz o AddRoundKey inicial — recupera o plaintext original

        return FromState(s);                     // serializa a matriz de volta para 16 bytes — este é o bloco decifrado
    }
}
