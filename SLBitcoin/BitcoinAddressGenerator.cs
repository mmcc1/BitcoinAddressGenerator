using System;
using System.Collections.Generic;
using System.Text;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;

namespace SLBitcoin
{
    [Serializable]
    public class KeyPair
    {
        public string strPublicAddress;
        public byte[] bPublicAddress;
        public string strPrivateKey;
        public byte[] bytePublicAddress;
        public byte[] bytePrivateKey;
    }

    public class BitcoinAddressGenerator
    {
        private const int PrivateKeyLength = 32;

        private const byte AddressType = 0x00;

        private const byte PrivateKeyType = 0x80;

        private const string Base58Alphabet =
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

        private static readonly X9ECParameters CurveParameters =
            SecNamedCurves.GetByName("secp256k1");

        private static readonly BigInteger CurveOrder =
            CurveParameters.N;

        private static readonly BigInteger Base58Radix =
            BigInteger.ValueOf(58);

        public BitcoinAddressGenerator()
        {
        }

        /// <summary>
        /// Generates the requested number of Bitcoin key pairs.
        /// </summary>
        public List<KeyPair> CreateKeys(int _numKeys)
        {
            if (_numKeys < 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(_numKeys),
                    "The number of keys cannot be negative.");
            }

            List<KeyPair> keyPair = new List<KeyPair>(_numKeys);

            SecureRandom secRnd = new SecureRandom();

            try
            {
                for (int i = 0; i < _numKeys; i++)
                {
                    byte[] privKey = GenerateKey(secRnd);

                    try
                    {
                        KeyPair kP = CreateKeyPair(privKey);

                        keyPair.Add(kP);
                    }
                    finally
                    {
                        Array.Clear(
                            privKey,
                            0,
                            privKey.Length);
                    }
                }

                return keyPair;
            }
            catch
            {
                ClearPrivateKeys(keyPair);

                throw;
            }
        }

        /// <summary>
        /// Generates Bitcoin key pairs from supplied private keys.
        /// </summary>
        public List<KeyPair> CreateKeys(
            int _numKeys,
            List<byte[]> privKeys)
        {
            if (_numKeys < 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(_numKeys),
                    "The number of keys cannot be negative.");
            }

            if (privKeys == null)
            {
                throw new ArgumentNullException(
                    nameof(privKeys));
            }

            if (_numKeys > privKeys.Count)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(_numKeys),
                    "The requested number of keys exceeds " +
                    "the number of supplied private keys.");
            }

            List<KeyPair> keyPair = new List<KeyPair>(_numKeys);

            try
            {
                for (int i = 0; i < _numKeys; i++)
                {
                    byte[] suppliedKey = privKeys[i];

                    if (suppliedKey == null)
                    {
                        throw new ArgumentException(
                            $"Private key at index {i} is null.",
                            nameof(privKeys));
                    }

                    byte[] privKey = (byte[])suppliedKey.Clone();

                    try
                    {
                        ValidatePrivateKey(privKey);

                        KeyPair kP = CreateKeyPair(privKey);

                        keyPair.Add(kP);
                    }
                    finally
                    {
                        Array.Clear(
                            privKey,
                            0,
                            privKey.Length);
                    }
                }

                return keyPair;
            }
            catch
            {
                ClearPrivateKeys(keyPair);

                throw;
            }
        }

        /// <summary>
        /// Constructs a Bitcoin key pair from a valid private key.
        /// </summary>
        private KeyPair CreateKeyPair(byte[] privKey)
        {
            byte[] pubaddr = ComputePublicKey(privKey);

            string publicAddress = GetAddressBase58(pubaddr);

            byte[] decodedPublicAddress = null;

            BitcoinUtils.B58Decode(
                publicAddress,
                ref decodedPublicAddress);

            if (decodedPublicAddress == null)
            {
                throw new InvalidOperationException(
                    "The generated Bitcoin address could not be decoded.");
            }

            string privateKeyWif = PrivateKeyBase58(privKey);

            KeyPair kP = new KeyPair();

            kP.strPublicAddress = publicAddress;

            kP.strPrivateKey = privateKeyWif;

            kP.bytePublicAddress = pubaddr;

            kP.bytePrivateKey = (byte[])privKey.Clone();

            kP.bPublicAddress = decodedPublicAddress;

            return kP;
        }

        /// <summary>
        /// Generates a uniformly distributed private key within
        /// the valid secp256k1 scalar range.
        /// </summary>
        private byte[] GenerateKey(SecureRandom secRnd)
        {
            byte[] privKey = new byte[PrivateKeyLength];

            try
            {
                while (true)
                {
                    secRnd.NextBytes(privKey);

                    BigInteger privateScalar =
                        new BigInteger(1, privKey);

                    if (
                        privateScalar.SignValue > 0 &&
                        privateScalar.CompareTo(CurveOrder) < 0
                    )
                    {
                        return privKey;
                    }
                }
            }
            catch
            {
                Array.Clear(
                    privKey,
                    0,
                    privKey.Length);

                throw;
            }
        }

        /// <summary>
        /// Validates the length and numerical range of a private key.
        /// </summary>
        private void ValidatePrivateKey(byte[] privKey)
        {
            if (privKey == null)
            {
                throw new ArgumentNullException(
                    nameof(privKey));
            }

            if (privKey.Length != PrivateKeyLength)
            {
                throw new ArgumentException(
                    "A Bitcoin private key must contain exactly 32 bytes.",
                    nameof(privKey));
            }

            BigInteger privateScalar =
                new BigInteger(1, privKey);

            if (
                privateScalar.SignValue <= 0 ||
                privateScalar.CompareTo(CurveOrder) >= 0
            )
            {
                throw new ArgumentOutOfRangeException(
                    nameof(privKey),
                    "The private key is outside the valid " +
                    "secp256k1 scalar range.");
            }
        }

        #region Sha256

        private byte[] ComputeSha256(byte[] ofwhat)
        {
            if (ofwhat == null)
            {
                throw new ArgumentNullException(
                    nameof(ofwhat));
            }

            Sha256Digest sha256 = new Sha256Digest();

            sha256.BlockUpdate(
                ofwhat,
                0,
                ofwhat.Length);

            byte[] rv = new byte[sha256.GetDigestSize()];

            sha256.DoFinal(rv, 0);

            return rv;
        }

        #endregion

        /// <summary>
        /// Computes the uncompressed secp256k1 public key
        /// corresponding to the supplied private key.
        /// </summary>
        private byte[] ComputePublicKey(byte[] privKey)
        {
            ValidatePrivateKey(privKey);

            BigInteger privateScalar =
                new BigInteger(1, privKey);

            ECPoint publicPoint = CurveParameters.G
                .Multiply(privateScalar)
                .Normalize();

            if (publicPoint.IsInfinity)
            {
                throw new InvalidOperationException(
                    "Public key calculation produced a point at infinity.");
            }

            // Preserve the original uncompressed public key format.
            byte[] pubaddr = publicPoint.GetEncoded(false);

            return pubaddr;
        }

        /// <summary>
        /// Encodes a supplied private key using the mainnet,
        /// uncompressed Wallet Import Format.
        /// </summary>
        public string OutputToValidPrivateKey(byte[] array)
        {
            if (array == null)
            {
                throw new ArgumentNullException(
                    nameof(array));
            }

            byte[] privKey = (byte[])array.Clone();

            try
            {
                ValidatePrivateKey(privKey);

                return PrivateKeyBase58(privKey);
            }
            finally
            {
                Array.Clear(
                    privKey,
                    0,
                    privKey.Length);
            }
        }

        /// <summary>
        /// Encodes a private key using the mainnet,
        /// uncompressed Wallet Import Format.
        /// </summary>
        private string PrivateKeyBase58(byte[] privKey)
        {
            byte[] rv = new byte[PrivateKeyLength + 1];

            try
            {
                rv[0] = PrivateKeyType;

                Array.Copy(
                    privKey,
                    0,
                    rv,
                    1,
                    PrivateKeyLength);

                return ByteArrayToBase58Check(rv);
            }
            finally
            {
                Array.Clear(
                    rv,
                    0,
                    rv.Length);
            }
        }

        /// <summary>
        /// Appends a four-byte double SHA-256 checksum
        /// and encodes the resulting payload using Base58.
        /// </summary>
        private string ByteArrayToBase58Check(byte[] ba)
        {
            if (ba == null)
            {
                throw new ArgumentNullException(
                    nameof(ba));
            }

            byte[] bb = new byte[ba.Length + 4];

            byte[] firstHash = null;

            byte[] secondHash = null;

            try
            {
                Array.Copy(
                    ba,
                    0,
                    bb,
                    0,
                    ba.Length);

                firstHash = ComputeSha256(ba);

                secondHash = ComputeSha256(firstHash);

                Array.Copy(
                    secondHash,
                    0,
                    bb,
                    ba.Length,
                    4);

                return FromByteArray(bb);
            }
            finally
            {
                Array.Clear(
                    bb,
                    0,
                    bb.Length);

                if (firstHash != null)
                {
                    Array.Clear(
                        firstHash,
                        0,
                        firstHash.Length);
                }

                if (secondHash != null)
                {
                    Array.Clear(
                        secondHash,
                        0,
                        secondHash.Length);
                }
            }
        }

        /// <summary>
        /// Encodes a byte array using the Bitcoin Base58 alphabet.
        /// Leading zero bytes are preserved as leading '1' characters.
        /// </summary>
        public string FromByteArray(byte[] ba)
        {
            if (ba == null)
            {
                throw new ArgumentNullException(
                    nameof(ba));
            }

            if (ba.Length == 0)
            {
                return string.Empty;
            }

            BigInteger addrremain = new BigInteger(1, ba);

            StringBuilder encoded = new StringBuilder();

            while (addrremain.SignValue > 0)
            {
                BigInteger[] result =
                    addrremain.DivideAndRemainder(Base58Radix);

                addrremain = result[0];

                int remainder = result[1].IntValue;

                encoded.Append(Base58Alphabet[remainder]);
            }

            foreach (byte b in ba)
            {
                if (b != 0)
                {
                    break;
                }

                encoded.Append('1');
            }

            // Division produces the Base58 digits in reverse order.
            char[] characters = new char[encoded.Length];

            try
            {
                for (int i = 0; i < encoded.Length; i++)
                {
                    characters[i] =
                        encoded[encoded.Length - i - 1];
                }

                return new string(characters);
            }
            finally
            {
                Array.Clear(
                    characters,
                    0,
                    characters.Length);

                for (int i = 0; i < encoded.Length; i++)
                {
                    encoded[i] = '\0';
                }

                encoded.Clear();
            }
        }

        /// <summary>
        /// Generates a legacy mainnet P2PKH Bitcoin address
        /// from the supplied public key.
        /// </summary>
        private string GetAddressBase58(byte[] pubaddr)
        {
            byte[] hash160 = ComputeHash160(pubaddr);

            byte[] hex2 = new byte[hash160.Length + 1];

            hex2[0] = AddressType;

            Array.Copy(
                hash160,
                0,
                hex2,
                1,
                hash160.Length);

            string address = ByteArrayToBase58Check(hex2);

            return address;
        }

        /// <summary>
        /// Computes RIPEMD-160 of the SHA-256 hash
        /// of the supplied public key.
        /// </summary>
        private byte[] ComputeHash160(byte[] pubaddr)
        {
            byte[] shaofpubkey = ComputeSha256(pubaddr);

            RipeMD160Digest rip = new RipeMD160Digest();

            rip.BlockUpdate(
                shaofpubkey,
                0,
                shaofpubkey.Length);

            byte[] result = new byte[rip.GetDigestSize()];

            rip.DoFinal(result, 0);

            return result;
        }

        /// <summary>
        /// Clears private key material from a partially completed
        /// collection when key generation fails.
        /// </summary>
        private void ClearPrivateKeys(List<KeyPair> keyPair)
        {
            foreach (KeyPair kP in keyPair)
            {
                if (kP.bytePrivateKey != null)
                {
                    Array.Clear(
                        kP.bytePrivateKey,
                        0,
                        kP.bytePrivateKey.Length);

                    kP.bytePrivateKey = null;
                }

                kP.strPrivateKey = null;
            }

            keyPair.Clear();
        }
    }
}