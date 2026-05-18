namespace AES;

static class AesCore
{
    // O estado AES é uma matriz 4x4 de bytes (16 bytes = 1 bloco)
    // state[linha][coluna]

    // === KEY SCHEDULE ===

    // Expande a chave de 16 bytes em 11 subchaves de 16 bytes cada (10 rounds + 1 inicial)
    public static byte[][] ExpandKey(byte[] key)
    {
        var w = new byte[44][];
        for (int i = 0; i < 44; i++) w[i] = new byte[4];

        // As 4 primeiras palavras são a própria chave
        for (int i = 0; i < 4; i++)
            Array.Copy(key, i * 4, w[i], 0, 4);

        for (int i = 4; i < 44; i++)
        {
            byte[] temp = (byte[])w[i - 1].Clone();

            if (i % 4 == 0)
                temp = XorWord(SubWord(RotWord(temp)), new byte[] { AesTables.Rcon[i / 4], 0, 0, 0 });

            w[i] = XorWord(w[i - 4], temp);
        }

        // Agrupa as 44 palavras em 11 subchaves de 4 palavras (16 bytes)
        var roundKeys = new byte[11][];
        for (int r = 0; r < 11; r++)
        {
            roundKeys[r] = new byte[16];
            for (int j = 0; j < 4; j++)
                Array.Copy(w[r * 4 + j], 0, roundKeys[r], j * 4, 4);
        }
        return roundKeys;
    }

    // Rotaciona uma palavra de 4 bytes para a esquerda: [a,b,c,d] → [b,c,d,a]
    static byte[] RotWord(byte[] w) => [w[1], w[2], w[3], w[0]];

    // Aplica a SBox em cada byte da palavra
    static byte[] SubWord(byte[] w) => [AesTables.SBox[w[0]], AesTables.SBox[w[1]], AesTables.SBox[w[2]], AesTables.SBox[w[3]]];

    // XOR byte a byte entre duas palavras
    static byte[] XorWord(byte[] a, byte[] b) => [
        (byte)(a[0] ^ b[0]), (byte)(a[1] ^ b[1]),
        (byte)(a[2] ^ b[2]), (byte)(a[3] ^ b[3])
    ];

    // === OPERAÇÕES DO ESTADO ===

    // Converte 16 bytes (coluna maior) para matriz estado [linha][coluna]
    static byte[,] ToState(byte[] block)
    {
        var s = new byte[4, 4];
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                s[r, c] = block[c * 4 + r];
        return s;
    }

    // Converte matriz estado de volta para 16 bytes
    static byte[] FromState(byte[,] s)
    {
        var b = new byte[16];
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                b[c * 4 + r] = s[r, c];
        return b;
    }

    // XOR do estado com a subchave do round
    static void AddRoundKey(byte[,] s, byte[] roundKey)
    {
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                s[r, c] ^= roundKey[c * 4 + r];
    }

    // Substitui cada byte do estado pela SBox
    static void SubBytes(byte[,] s)
    {
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r, c] = AesTables.SBox[s[r, c]];
    }

    // Inverso do SubBytes — usa a InvSBox
    static void InvSubBytes(byte[,] s)
    {
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                s[r, c] = AesTables.InvSBox[s[r, c]];
    }

    // Rotaciona cada linha i do estado i posições para a esquerda
    static void ShiftRows(byte[,] s)
    {
        for (int r = 1; r < 4; r++)
        {
            byte[] row = [s[r, 0], s[r, 1], s[r, 2], s[r, 3]];
            for (int c = 0; c < 4; c++)
                s[r, c] = row[(c + r) % 4];
        }
    }

    // Rotaciona cada linha i do estado i posições para a direita (inverso)
    static void InvShiftRows(byte[,] s)
    {
        for (int r = 1; r < 4; r++)
        {
            byte[] row = [s[r, 0], s[r, 1], s[r, 2], s[r, 3]];
            for (int c = 0; c < 4; c++)
                s[r, c] = row[(c - r + 4) % 4];
        }
    }

    // Mistura colunas: multiplicação matricial em GF(2^8) com a matriz MixColumns
    static void MixColumns(byte[,] s)
    {
        for (int c = 0; c < 4; c++)
        {
            byte s0 = s[0, c], s1 = s[1, c], s2 = s[2, c], s3 = s[3, c];
            // Cada novo byte é combinação linear dos 4 bytes da coluna
            s[0, c] = (byte)(AesTables.GFMul(0x02, s0) ^ AesTables.GFMul(0x03, s1) ^ s2 ^ s3);
            s[1, c] = (byte)(s0 ^ AesTables.GFMul(0x02, s1) ^ AesTables.GFMul(0x03, s2) ^ s3);
            s[2, c] = (byte)(s0 ^ s1 ^ AesTables.GFMul(0x02, s2) ^ AesTables.GFMul(0x03, s3));
            s[3, c] = (byte)(AesTables.GFMul(0x03, s0) ^ s1 ^ s2 ^ AesTables.GFMul(0x02, s3));
        }
    }

    // Inverso do MixColumns — usa coeficientes 0x0e, 0x0b, 0x0d, 0x09
    static void InvMixColumns(byte[,] s)
    {
        for (int c = 0; c < 4; c++)
        {
            byte s0 = s[0, c], s1 = s[1, c], s2 = s[2, c], s3 = s[3, c];
            s[0, c] = (byte)(AesTables.GFMul(0x0e, s0) ^ AesTables.GFMul(0x0b, s1) ^ AesTables.GFMul(0x0d, s2) ^ AesTables.GFMul(0x09, s3));
            s[1, c] = (byte)(AesTables.GFMul(0x09, s0) ^ AesTables.GFMul(0x0e, s1) ^ AesTables.GFMul(0x0b, s2) ^ AesTables.GFMul(0x0d, s3));
            s[2, c] = (byte)(AesTables.GFMul(0x0d, s0) ^ AesTables.GFMul(0x09, s1) ^ AesTables.GFMul(0x0e, s2) ^ AesTables.GFMul(0x0b, s3));
            s[3, c] = (byte)(AesTables.GFMul(0x0b, s0) ^ AesTables.GFMul(0x0d, s1) ^ AesTables.GFMul(0x09, s2) ^ AesTables.GFMul(0x0e, s3));
        }
    }

    // === CIFRAGEM / DECIFRAGEM DE UM BLOCO ===

    // Cifra um único bloco de 16 bytes com AES-128 (10 rounds)
    public static byte[] EncryptBlock(byte[] block, byte[][] roundKeys)
    {
        var s = ToState(block);

        AddRoundKey(s, roundKeys[0]); // Round inicial: só AddRoundKey

        for (int round = 1; round <= 9; round++)
        {
            SubBytes(s);
            ShiftRows(s);
            MixColumns(s);
            AddRoundKey(s, roundKeys[round]);
        }

        // Último round: sem MixColumns
        SubBytes(s);
        ShiftRows(s);
        AddRoundKey(s, roundKeys[10]);

        return FromState(s);
    }

    // Decifra um único bloco de 16 bytes com AES-128 (10 rounds invertidos)
    public static byte[] DecryptBlock(byte[] block, byte[][] roundKeys)
    {
        var s = ToState(block);

        AddRoundKey(s, roundKeys[10]); // Começa do round 10

        for (int round = 9; round >= 1; round--)
        {
            InvShiftRows(s);
            InvSubBytes(s);
            AddRoundKey(s, roundKeys[round]);
            InvMixColumns(s);
        }

        // Último round inverso: sem InvMixColumns
        InvShiftRows(s);
        InvSubBytes(s);
        AddRoundKey(s, roundKeys[0]);

        return FromState(s);
    }
}
