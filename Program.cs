using AES;

Console.WriteLine("=== AES-128 Cifragem/Decifragem ===\n");

// --- Operação ---
Console.WriteLine("Operação:");
Console.WriteLine("  1 - Cifrar");
Console.WriteLine("  2 - Decifrar");
Console.Write("Escolha: ");
string op = Console.ReadLine()!.Trim();
bool cifrar = op == "1";

// --- Arquivos ---
Console.Write("\nArquivo de entrada: ");
string inputPath = Console.ReadLine()!.Trim();
if (!File.Exists(inputPath))
{
    Console.WriteLine("Arquivo não encontrado.");
    return;
}

Console.Write("Arquivo de saída: ");
string outputPath = Console.ReadLine()!.Trim();

// --- Chave ---
Console.Write("\nChave (16 valores decimais separados por vírgula): ");
byte[] key = ParseBytes(Console.ReadLine()!, 16, "chave");

// --- Modo ---
Console.WriteLine("\nModo:");
Console.WriteLine("  1 - ECB");
Console.WriteLine("  2 - CBC");
Console.Write("Escolha: ");
string modeInput = Console.ReadLine()!.Trim();
bool useCbc = modeInput == "2";

// --- IV (só no CBC) ---
byte[] iv = new byte[16];
if (useCbc)
{
    Console.Write("\nIV (16 valores decimais separados por vírgula): ");
    iv = ParseBytes(Console.ReadLine()!, 16, "IV");
}

// --- Processamento ---
byte[] input = File.ReadAllBytes(inputPath);
byte[][] roundKeys = AesCore.ExpandKey(key);
byte[] output;

try
{
    if (cifrar)
        output = useCbc ? AesModes.CbcEncrypt(input, roundKeys, iv) : AesModes.EcbEncrypt(input, roundKeys);
    else
        output = useCbc ? AesModes.CbcDecrypt(input, roundKeys, iv) : AesModes.EcbDecrypt(input, roundKeys);

    File.WriteAllBytes(outputPath, output);
    Console.WriteLine($"\nConcluído. Arquivo salvo em: {outputPath}");
}
catch (Exception ex)
{
    Console.WriteLine($"\nErro: {ex.Message}");
}

// Lê uma sequência de bytes decimais separados por vírgula e valida o tamanho esperado
static byte[] ParseBytes(string input, int expectedCount, string name)
{
    string[] parts = input.Split(',');
    if (parts.Length != expectedCount)
        throw new ArgumentException($"A {name} deve ter exatamente {expectedCount} valores.");

    byte[] bytes = new byte[expectedCount];
    for (int i = 0; i < expectedCount; i++)
        bytes[i] = byte.Parse(parts[i].Trim());

    return bytes;
}
