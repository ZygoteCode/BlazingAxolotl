using System.Diagnostics;

public class Program
{
    public static void Main()
    {
        try
        {
            Console.Title = "BlazingAxolotl | Made by https://github.com/ZygoteCode/";
            using var cryptoEngine = new BlazingAxolotl();

            string secretPassword = "MyPasswordToBeProtected";
            byte[] inputBytes = System.Text.Encoding.UTF8.GetBytes(secretPassword);

            Console.WriteLine("Generating hash (AVX2 + Memory Hardening)...");
            byte[] secureBlob = cryptoEngine.ComputeHash(inputBytes);
            Console.WriteLine($"Blob generated (64 bytes): {BitConverter.ToString(secureBlob).Substring(0, 50)}...");

            Console.WriteLine("\nVerifying using the correct password...");
            bool isValid = cryptoEngine.VerifyHash(inputBytes, secureBlob);
            Console.WriteLine($"Result: {(isValid ? "VALID (Success)" : "INVALID (Error)")}");

            Console.WriteLine("\nVerifying using a wrong password...");
            byte[] wrongBytes = System.Text.Encoding.UTF8.GetBytes("WrongPassword123");
            bool isInvalid = cryptoEngine.VerifyHash(wrongBytes, secureBlob);
            Console.WriteLine($"Result: {(isInvalid ? "VALIDO (Error)" : "INVALID (Success)")}");

            Stopwatch stopwatch = new Stopwatch();
            stopwatch.Start();
            Console.WriteLine("Testing 100.000 iterations (calculating time)...");

            for (int i = 0; i < 100000; i++)
            {
                byte[] newHash = cryptoEngine.ComputeHash(inputBytes);
            }

            stopwatch.Stop();
            Console.WriteLine("Finished testing 100.000 iterations, total time took: " + stopwatch.ElapsedMilliseconds + "ms.");

            Console.WriteLine("Testing Axolotl security now...");
            AxolotlSecurityTester.RunSuite();

            Console.WriteLine("Testing Axolotl performance now...");
            AxolotlPerformanceTester.RunBenchmark();

            Console.WriteLine("\r\n\r\nEverything is done! Press ENTER to exit from the program.");
            Console.ReadLine();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Critical Error: {ex.Message}");
        }
    }
}