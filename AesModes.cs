namespace AES; // mesmo namespace das outras classes do projeto

static class AesModes // classe estática: agrupa os modos de operação e o gerenciamento de padding
{
    // ═══════════════════════════════════════════════════════════════════
    // PADDING PKCS#7
    // AES exige blocos de exatamente 16 bytes. O padding completa o último bloco.
    // ═══════════════════════════════════════════════════════════════════

    // Adiciona padding PKCS#7: preenche os bytes finais com o valor igual à quantidade adicionada.
    // Exemplo: dado de 13 bytes → faltam 3 → adiciona [0x03, 0x03, 0x03]
    public static byte[] AddPkcs7(byte[] data)
    {
        int padLen = 16 - (data.Length % 16);            // calcula quantos bytes faltam para completar o próximo múltiplo de 16
                                                          // se data.Length já é múltiplo de 16, padLen = 16 (bloco inteiro de padding — obrigatório pelo PKCS#7)
        var padded = new byte[data.Length + padLen];      // cria novo array com o tamanho original + bytes de padding
        Array.Copy(data, padded, data.Length);            // copia todos os bytes originais para o início do novo array
        for (int i = data.Length; i < padded.Length; i++) // preenche as posições de padding
            padded[i] = (byte)padLen;                     // cada byte de padding recebe o VALOR de quantos bytes foram adicionados
        return padded;                                    // retorna o dado com padding aplicado, pronto para cifrar
    }

    // Remove o padding PKCS#7 após a decifragem, recuperando o dado original.
    public static byte[] RemovePkcs7(byte[] data)
    {
        int padLen = data[^1];                            // lê o último byte — ele informa quantos bytes de padding existem (sintaxe [^1] = último elemento)
        if (padLen < 1 || padLen > 16)                   // valida: padding deve ser entre 1 e 16; fora disso indica dado corrompido ou chave/IV errado
            throw new Exception("Padding PKCS#7 inválido.");
        return data[..^padLen];                           // retorna o array sem os últimos padLen bytes (sintaxe [..^n] = do início até n posições antes do fim)
    }

    // ═══════════════════════════════════════════════════════════════════
    // ECB — ELECTRONIC CODEBOOK
    // Cada bloco de 16 bytes é cifrado/decifrado de forma INDEPENDENTE.
    // Simples, mas blocos de plaintext iguais geram ciphertexts iguais (vulnerabilidade).
    // ═══════════════════════════════════════════════════════════════════

    public static byte[] EcbEncrypt(byte[] data, byte[][] roundKeys)
    {
        data = AesModes.AddPkcs7(data);                  // garante que o dado tem tamanho múltiplo de 16 com padding
        var output = new byte[data.Length];              // reserva espaço para o ciphertext (mesmo tamanho do dado com padding)
        for (int i = 0; i < data.Length; i += 16)       // avança de 16 em 16 bytes — um bloco por iteração
            Array.Copy(                                  // cifra o bloco e copia o resultado para a posição correta no output
                AesCore.EncryptBlock(data[i..(i + 16)], roundKeys), // data[i..(i+16)] extrai o bloco atual (slice de 16 bytes)
                0, output, i, 16);                       // copia os 16 bytes cifrados para output a partir do índice i
        return output;                                   // retorna o ciphertext completo
    }

    public static byte[] EcbDecrypt(byte[] data, byte[][] roundKeys)
    {
        var output = new byte[data.Length];              // reserva espaço para o plaintext decifrado
        for (int i = 0; i < data.Length; i += 16)       // avança de 16 em 16 bytes — um bloco por iteração
            Array.Copy(                                  // decifra o bloco e copia o resultado para a posição correta
                AesCore.DecryptBlock(data[i..(i + 16)], roundKeys), // extrai e decifra o bloco atual
                0, output, i, 16);                       // copia os 16 bytes decifrados para output a partir do índice i
        return AesModes.RemovePkcs7(output);             // remove o padding do último bloco e retorna o dado original
    }

    // ═══════════════════════════════════════════════════════════════════
    // CBC — CIPHER BLOCK CHAINING
    // Cada bloco de plaintext faz XOR com o bloco cifrado ANTERIOR antes de cifrar.
    // O primeiro bloco usa o IV no lugar do bloco anterior.
    // Blocos iguais produzem ciphertexts diferentes — elimina os padrões do ECB.
    // ═══════════════════════════════════════════════════════════════════

    public static byte[] CbcEncrypt(byte[] data, byte[][] roundKeys, byte[] iv)
    {
        data = AesModes.AddPkcs7(data);                  // garante que o dado tem tamanho múltiplo de 16 com padding
        var output = new byte[data.Length];              // reserva espaço para o ciphertext
        byte[] prev = iv;                                // o primeiro bloco encadeia com o IV; os seguintes com o ciphertext anterior

        for (int i = 0; i < data.Length; i += 16)       // avança de 16 em 16 bytes — um bloco por iteração
        {
            byte[] block = XorBlocks(data[i..(i + 16)], prev); // XOR do bloco de plaintext atual com o bloco cifrado anterior (ou IV)
            prev = AesCore.EncryptBlock(block, roundKeys);      // cifra o resultado do XOR — o ciphertext produzido é o novo "prev"
            Array.Copy(prev, 0, output, i, 16);                 // grava o bloco cifrado na posição correta do output
        }
        return output;                                   // retorna o ciphertext encadeado completo
    }

    public static byte[] CbcDecrypt(byte[] data, byte[][] roundKeys, byte[] iv)
    {
        var output = new byte[data.Length];              // reserva espaço para o plaintext decifrado
        byte[] prev = iv;                                // começa encadeando com o IV — igual à cifragem

        for (int i = 0; i < data.Length; i += 16)       // avança de 16 em 16 bytes — um bloco por iteração
        {
            byte[] block = data[i..(i + 16)];           // extrai o bloco de ciphertext atual (16 bytes)
            byte[] decrypted = AesCore.DecryptBlock(block, roundKeys); // decifra o bloco — ainda não é o plaintext final
            Array.Copy(XorBlocks(decrypted, prev), 0, output, i, 16); // XOR com o bloco CIFRADO anterior recupera o plaintext: P_i = Decrypt(C_i) ⊕ C_{i-1}
            prev = block;                                // o bloco CIFRADO atual (não o decifrado) vira o "prev" para o próximo
        }
        return AesModes.RemovePkcs7(output);             // remove o padding do último bloco e retorna o dado original
    }

    // ── XorBlocks ────────────────────────────────────────────────────
    // XOR byte a byte entre dois blocos de exatamente 16 bytes.
    // Cria e retorna um novo array — não modifica os originais.
    static byte[] XorBlocks(byte[] a, byte[] b)
    {
        var result = new byte[16];                       // cria o array de resultado com 16 bytes
        for (int i = 0; i < 16; i++)                    // percorre cada um dos 16 bytes
            result[i] = (byte)(a[i] ^ b[i]);            // XOR entre os bytes de mesma posição; (byte) trunca o int para 8 bits
        return result;                                   // retorna o bloco resultante do XOR
    }
}
