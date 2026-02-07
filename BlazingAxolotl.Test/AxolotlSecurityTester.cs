using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

public static class AxolotlSecurityTester
{
    public static void RunSuite()
    {
        using var hasher = new BlazingAxolotl();

        Console.WriteLine("--- BlazingAxolotl Security Analysis ---");
        TestAvalancheEffect(hasher);
        TestTruncatedCollisions(hasher, 1_000_000, 4); // Test su 4 byte (32 bit)
    }

    /// <summary>
    /// Verifica l'effetto valanga: un cambio di 1 bit nell'input deve 
    /// causare una variazione media del 50% dei bit dell'output.
    /// </summary>
    private static void TestAvalancheEffect(BlazingAxolotl hasher)
    {
        byte[] input1 = Encoding.UTF8.GetBytes("The quick brown fox jumps over the lazy dog");
        byte[] input2 = (byte[])input1.Clone();
        input2[0] ^= 1; // Cambiamo esattamente 1 bit

        byte[] hash1 = ExtractHash(hasher.ComputeHash(input1));
        byte[] hash2 = ExtractHash(hasher.ComputeHash(input2));

        int changedBits = CountDifferentBits(hash1, hash2);
        double percentage = (changedBits / 256.0) * 100;

        Console.WriteLine($"[AVALANCHE] Bits changed: {changedBits}/256 ({percentage:F2}%)");
        Console.WriteLine(percentage >= 45 && percentage <= 55
            ? "RESULT: PASS (Ideal distribution)"
            : "RESULT: FAIL (Bias detected)");
    }

    /// <summary>
    /// Cerca collisioni su un hash troncato a N byte.
    /// Dimostra la distribuzione uniforme dei digest.
    /// </summary>
    private static void TestTruncatedCollisions(BlazingAxolotl hasher, int iterations, int truncateBytes)
    {
        Console.WriteLine($"[COLLISION] Testing {iterations} hashes truncated to {truncateBytes * 8} bits...");

        var seenHashes = new Dictionary<string, string>();
        int collisions = 0;

        for (int i = 0; i < iterations; i++)
        {
            byte[] input = BitConverter.GetBytes(i);
            byte[] fullBlob = hasher.ComputeHash(input);

            // Estraiamo solo i byte troncati del digest (non il salt)
            string truncatedHash = BitConverter.ToString(fullBlob, 32, truncateBytes);

            if (seenHashes.TryGetValue(truncatedHash, out string originalInput))
            {
                collisions++;
                // Console.WriteLine($"Collision found: '{i}' and '{originalInput}' map to {truncatedHash}");
            }
            else
            {
                seenHashes[truncatedHash] = i.ToString();
            }
        }

        Console.WriteLine($"[COLLISION] Found {collisions} collisions in {iterations} iterations.");
        // Secondo il paradosso del compleanno, per 32 bit e 1M di iterazioni, ci aspettiamo collisioni.
    }

    private static byte[] ExtractHash(byte[] blob) => blob.Skip(32).Take(32).ToArray();

    private static int CountDifferentBits(byte[] b1, byte[] b2)
    {
        int count = 0;
        for (int i = 0; i < b1.Length; i++)
        {
            int diff = b1[i] ^ b2[i];
            for (int j = 0; j < 8; j++)
                if (((diff >> j) & 1) == 1) count++;
        }
        return count;
    }
}