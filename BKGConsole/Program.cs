using BKG;

namespace BitcoinKeyGenerator
{
    class Program
    {
        private const int NumberOfBatches = 50;

        private const int KeysPerBatch = 100;

        private static readonly BitcoinAddressGenerator Generator =
            new BitcoinAddressGenerator();

        static void Main(string[] args)
        {
            for (int i = 0; i < NumberOfBatches; i++)
            {
                CKeys();
            }

            Console.ReadKey();
        }

        /// <summary>
        /// Generates an independent Bitcoin key pair.
        /// </summary>
        private static KeyPair GenKey()
        {
            return Generator.CreateKeys(1)[0];
        }

        /// <summary>
        /// Writes a Bitcoin key pair to the console.
        /// </summary>
        private static void WriteConsole(KeyPair k)
        {
            Console.WriteLine(
                $"Private Key: {k.strPrivateKey}, " +
                $"Public Address: {k.strPublicAddress}");
        }

        /// <summary>
        /// Generates a batch of Bitcoin key pairs in parallel.
        /// </summary>
        private static void CKeys()
        {
            KeyPair[] keyPairs = new KeyPair[KeysPerBatch];

            Parallel.For(
                0,
                KeysPerBatch,
                i =>
                {
                    keyPairs[i] = GenKey();
                });

            foreach (KeyPair keyPair in keyPairs)
            {
                WriteConsole(keyPair);
            }
        }
    }

    public class ThreadInfo
    {
        public string PrivateKey { get; set; } = string.Empty;

        public string PublicAddress { get; set; } = string.Empty;
    }
}