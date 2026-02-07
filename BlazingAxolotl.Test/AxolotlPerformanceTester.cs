using System.Diagnostics;

public static class AxolotlPerformanceTester
{
    public static void RunBenchmark()
    {
        using var hasher = new BlazingAxolotl();

        // Prepariamo 100MB di dati casuali per saturare la pipeline
        const int DataSize = 100 * 1024 * 1024;
        byte[] data = new byte[DataSize];
        new Random(42).NextBytes(data);

        Console.WriteLine($"--- BlazingAxolotl Performance Benchmark ---");
        Console.WriteLine($"Data size: {DataSize / (1024.0 * 1024.0):F2} MB");
        Console.WriteLine("Warming up JIT and CPU Turbo Boost...");

        // Warm-up (essenziale per evitare penalità di cold-start)
        for (int i = 0; i < 5; i++) hasher.ComputeHash(data);

        Console.WriteLine("Measuring...");

        Stopwatch sw = Stopwatch.StartNew();
        const int Iterations = 20; // Numero di passaggi per media statistica

        for (int i = 0; i < Iterations; i++)
        {
            hasher.ComputeHash(data);
        }

        sw.Stop();

        double totalSeconds = sw.Elapsed.TotalSeconds;
        double totalBytes = (double)DataSize * Iterations;
        double gbPerSecond = (totalBytes / totalSeconds) / (1024.0 * 1024.0 * 1024.0);

        Console.WriteLine("---------------------------------------------");
        Console.WriteLine($"Total time:     {sw.Elapsed.TotalMilliseconds:F2} ms");
        Console.WriteLine($"Avg time/call:  {sw.Elapsed.TotalMilliseconds / Iterations:F2} ms");
        Console.WriteLine($"Throughput:     {gbPerSecond:F4} GB/s");
        Console.WriteLine("---------------------------------------------");
    }
}