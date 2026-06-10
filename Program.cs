using AES; // importa o namespace AES, onde estão AesCore e AesModes

Console.WriteLine("=== AES-128 Cifragem/Decifragem ===\n"); // exibe o cabeçalho do programa

// ── Operação ─────────────────────────────────────────────────────────
Console.WriteLine("Operação:");
Console.WriteLine("  1 - Cifrar");
Console.WriteLine("  2 - Decifrar");
Console.Write("Escolha: ");
string op = Console.ReadLine()!.Trim(); // lê a escolha; ! suprime aviso de nullable; Trim() remove espaços acidentais
bool cifrar = op == "1";               // true se o usuário escolheu cifrar, false se escolheu decifrar

// ── Arquivos ──────────────────────────────────────────────────────────
Console.Write("\nArquivo de entrada: ");
string inputPath = Console.ReadLine()!.Trim(); // lê o caminho do arquivo de entrada
if (!File.Exists(inputPath))                   // verifica se o arquivo existe no disco antes de prosseguir
{
    Console.WriteLine("Arquivo não encontrado."); // informa o erro ao usuário
    return;                                        // encerra o programa — não há como continuar sem o arquivo
}

Console.Write("Arquivo de saída: ");
string outputPath = Console.ReadLine()!.Trim(); // lê o caminho do arquivo de saída (será criado se não existir)

// ── Chave ─────────────────────────────────────────────────────────────
Console.Write("\nChave (16 valores decimais separados por vírgula): ");
byte[] key = ParseBytes(Console.ReadLine()!, 16, "chave"); // converte "0,1,2,...,15" em byte[16]; valida tamanho

// ── Modo de operação ──────────────────────────────────────────────────
Console.WriteLine("\nModo:");
Console.WriteLine("  1 - ECB");
Console.WriteLine("  2 - CBC");
Console.Write("Escolha: ");
string modeInput = Console.ReadLine()!.Trim(); // lê a escolha do modo
bool useCbc = modeInput == "2";                // true se CBC, false se ECB

// ── IV (Initialization Vector) — só necessário no CBC ─────────────────
byte[] iv = new byte[16]; // inicializa o IV com 16 zeros (não será usado se o modo for ECB)
if (useCbc)               // apenas no CBC o IV faz sentido — no ECB cada bloco é independente
{
    Console.Write("\nIV (16 valores decimais separados por vírgula): ");
    iv = ParseBytes(Console.ReadLine()!, 16, "IV"); // converte "0,0,...,0" em byte[16]; valida tamanho
}

// ── Processamento ─────────────────────────────────────────────────────
byte[] input = File.ReadAllBytes(inputPath);   // lê todo o conteúdo do arquivo como bytes brutos (funciona com qualquer tipo de arquivo)
byte[][] roundKeys = AesCore.ExpandKey(key);   // expande a chave de 16 bytes nas 11 subchaves — feito uma vez, usado em todos os blocos
byte[] output;                                 // declarado fora do try para ser acessível após o bloco

try
{
    if (cifrar)  // escolhe qual função chamar com base nas duas flags (cifrar e useCbc)
        output = useCbc ? AesModes.CbcEncrypt(input, roundKeys, iv) : AesModes.EcbEncrypt(input, roundKeys); // cifra no modo escolhido
    else
        output = useCbc ? AesModes.CbcDecrypt(input, roundKeys, iv) : AesModes.EcbDecrypt(input, roundKeys); // decifra no modo escolhido

    File.WriteAllBytes(outputPath, output);               // grava o resultado (ciphertext ou plaintext) no arquivo de saída
    Console.WriteLine($"\nConcluído. Arquivo salvo em: {outputPath}"); // confirma o sucesso ao usuário
}
catch (Exception ex)
{
    Console.WriteLine($"\nErro: {ex.Message}"); // captura erros (ex: padding inválido = chave ou IV errado na decifragem)
}

// ── Função auxiliar: ParseBytes ───────────────────────────────────────
// Converte uma string de valores decimais separados por vírgula em um array de bytes.
// Exemplo: "0,1,2,...,15" → byte[] { 0, 1, 2, ..., 15 }
static byte[] ParseBytes(string input, int expectedCount, string name)
{
    string[] parts = input.Split(',');           // divide a string pelas vírgulas — cada parte é um número em texto
    if (parts.Length != expectedCount)           // valida que a quantidade de valores é exatamente a esperada (16 para chave e IV)
        throw new ArgumentException($"A {name} deve ter exatamente {expectedCount} valores.");

    byte[] bytes = new byte[expectedCount];      // cria o array de bytes do tamanho correto
    for (int i = 0; i < expectedCount; i++)     // converte cada parte de texto em número
        bytes[i] = byte.Parse(parts[i].Trim()); // Trim() remove espaços; byte.Parse converte texto para número (0–255)

    return bytes;                                // retorna o array de bytes pronto para uso
}
