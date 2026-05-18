namespace AES;

static class AesModes
{
    // === PKCS#7 PADDING ===

    // Adiciona padding para que o tamanho seja múltiplo de 16
    // O valor de cada byte de padding é igual ao número de bytes adicionados
    public static byte[] AddPkcs7(byte[] data)
    {
        int padLen = 16 - (data.Length % 16);
        var padded = new byte[data.Length + padLen];
        Array.Copy(data, padded, data.Length);
        for (int i = data.Length; i < padded.Length; i++)
            padded[i] = (byte)padLen;
        return padded;
    }

    // Remove o padding — valida antes de remover
    public static byte[] RemovePkcs7(byte[] data)
    {
        int padLen = data[^1]; // último byte indica quantos bytes de padding existem
        if (padLen < 1 || padLen > 16)
            throw new Exception("Padding PKCS#7 inválido.");
        return data[..^padLen];
    }

    // === ECB — Electronic Codebook ===
    // Cada bloco é cifrado/decifrado de forma independente

    public static byte[] EcbEncrypt(byte[] data, byte[][] roundKeys)
    {
        data = AesModes.AddPkcs7(data);
        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += 16)
            Array.Copy(AesCore.EncryptBlock(data[i..(i + 16)], roundKeys), 0, output, i, 16);
        return output;
    }

    public static byte[] EcbDecrypt(byte[] data, byte[][] roundKeys)
    {
        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += 16)
            Array.Copy(AesCore.DecryptBlock(data[i..(i + 16)], roundKeys), 0, output, i, 16);
        return AesModes.RemovePkcs7(output);
    }

    // === CBC — Cipher Block Chaining ===
    // Cada bloco de plaintext faz XOR com o bloco cifrado anterior antes de cifrar
    // O primeiro bloco usa o IV no lugar do bloco anterior

    public static byte[] CbcEncrypt(byte[] data, byte[][] roundKeys, byte[] iv)
    {
        data = AesModes.AddPkcs7(data);
        var output = new byte[data.Length];
        byte[] prev = iv; // começa encadeando com o IV

        for (int i = 0; i < data.Length; i += 16)
        {
            // XOR do bloco atual com o bloco cifrado anterior (ou IV)
            byte[] block = XorBlocks(data[i..(i + 16)], prev);
            prev = AesCore.EncryptBlock(block, roundKeys);
            Array.Copy(prev, 0, output, i, 16);
        }
        return output;
    }

    public static byte[] CbcDecrypt(byte[] data, byte[][] roundKeys, byte[] iv)
    {
        var output = new byte[data.Length];
        byte[] prev = iv;

        for (int i = 0; i < data.Length; i += 16)
        {
            byte[] block = data[i..(i + 16)];
            byte[] decrypted = AesCore.DecryptBlock(block, roundKeys);
            // XOR com o bloco cifrado anterior para recuperar o plaintext
            Array.Copy(XorBlocks(decrypted, prev), 0, output, i, 16);
            prev = block; // o bloco cifrado atual vira o "prev" para o próximo
        }
        return AesModes.RemovePkcs7(output);
    }

    // XOR byte a byte entre dois blocos de 16 bytes
    static byte[] XorBlocks(byte[] a, byte[] b)
    {
        var result = new byte[16];
        for (int i = 0; i < 16; i++) result[i] = (byte)(a[i] ^ b[i]);
        return result;
    }
}
