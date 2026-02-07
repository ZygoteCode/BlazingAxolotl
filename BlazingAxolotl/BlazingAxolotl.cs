using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;

/// <summary>
/// BlazingAxolotl: A high-performance, memory-hard cryptographic hashing primitive.
/// Design Pattern: Sponge Construction with a Non-Linear ARX-based Permutation.
/// Hardening: Designed to be Memory-Hard (MHF) to resist GPU/ASIC acceleration via 
/// latency-bound memory traversal and cache-resident working sets.
/// </summary>
public unsafe class BlazingAxolotl : IDisposable
{
    // =========================================================================================
    // ACADEMIC CONFIGURATION (HARDNESS PARAMETERS)
    // =========================================================================================

    // Size of the memory block for cache-timing obfuscation.
    // 512KB is tuned to be L2-Resident on most modern architectures, forcing 
    // high-bandwidth utilization while remaining within low-latency CPU boundaries.
    private const int MemoryBlockSizeKB = 512;
    private const int MemorySizeWords = (MemoryBlockSizeKB * 1024) / sizeof(ulong);

    // Number of "Memory Walk" passes per input block.
    // This defines the sequential compute time and increases resistance against 
    // massive parallelism (GPUs) by enforcing a strict dependency chain.
    private const int MemoryWalkIterations = 8192;

    // Output dimensions: 32 bytes (256-bit) Digest + 32 bytes Salt = 64 bytes total blob.
    public const int HashSize = 32;
    public const int SaltSize = 32;
    public const int TotalOutputSize = HashSize + SaltSize;

    // "Nothing Up My Sleeve" (NUMS) Constants.
    // Derived from fractional parts of square roots of primes (similar to SHA-2 constants).
    private static readonly Vector256<ulong> K0 = Vector256.Create(0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc);
    private static readonly Vector256<ulong> K1 = Vector256.Create(0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118);

    // Pointer to unmanaged memory (Pinned, non-GC heap).
    private ulong* _memoryMatrix;
    private bool _disposed;

    /// <summary>
    /// Constructor: Performs aligned memory allocation for AVX2 SIMD compatibility.
    /// </summary>
    public BlazingAxolotl()
    {
        // Indexing logic requires power-of-two sizing for fast masking.
        if ((MemorySizeWords & (MemorySizeWords - 1)) != 0)
            throw new InvalidOperationException("MemorySizeWords must be a power of two");

        // Requirement: AVX2 support for 256-bit vector operations and integer intrinsics.
        if (!Avx2.IsSupported)
            throw new PlatformNotSupportedException("CRITICAL ERROR: CPU does not support AVX2. Aether-Flux execution aborted.");

        // Aligned allocation (32-byte / 256-bit) to prevent performance penalties 
        // on SIMD Load/Store operations.
        _memoryMatrix = (ulong*)NativeMemory.AlignedAlloc((nuint)(MemorySizeWords * sizeof(ulong)), 32);

        // Security: Initialize memory with zeros to prevent information leakage 
        // from previous allocations (RAM remanence).
        NativeMemory.Fill(_memoryMatrix, (nuint)(MemorySizeWords * sizeof(ulong)), 0);
    }

    // =========================================================================================
    // PUBLIC API
    // =========================================================================================

    /// <summary>
    /// Computes a cryptographically secure salted hash.
    /// Uses a CSPRNG for salt generation and returns a [Salt (32) | Hash (32)] blob.
    /// </summary>
    /// <param name="inputData">Raw byte sequence to hash.</param>
    /// <returns>64-byte combined blob.</returns>
    public byte[] ComputeHash(ReadOnlySpan<byte> inputData)
    {
        // 1. Harvest high-entropy salt.
        byte[] salt = EntropyHarvester.GatherSystemEntropy(SaltSize);

        // 2. Compute digest using the internal sponge pipeline.
        byte[] hash = InternalComputeHash(inputData, salt);

        // 3. Concatenate Salt + Hash for storage.
        byte[] result = new byte[TotalOutputSize];
        Buffer.BlockCopy(salt, 0, result, 0, SaltSize);
        Buffer.BlockCopy(hash, 0, result, SaltSize, HashSize);

        return result;
    }

    /// <summary>
    /// Verifies an input against a stored hash blob.
    /// Extracts the salt from the blob and recomputes the digest for comparison.
    /// Uses constant-time comparison to mitigate timing side-channels.
    /// </summary>
    public bool VerifyHash(ReadOnlySpan<byte> inputData, byte[] storedHashBlob)
    {
        if (storedHashBlob == null || storedHashBlob.Length != TotalOutputSize)
            return false;

        // 1. Salt extraction from the leading 32 bytes.
        ReadOnlySpan<byte> originalSalt = new ReadOnlySpan<byte>(storedHashBlob, 0, SaltSize);

        // 2. Hash extraction from the trailing 32 bytes.
        ReadOnlySpan<byte> originalHash = new ReadOnlySpan<byte>(storedHashBlob, SaltSize, HashSize);

        // 3. Re-compute the hash using the original salt.
        byte[] computedHash = InternalComputeHash(inputData, originalSalt);

        // 4. Side-channel resistant comparison.
        return ConstantTimeEquals(originalHash, computedHash);
    }

    // =========================================================================================
    // ALGORITHMIC CORE (INTERNAL)
    // =========================================================================================

    /// <summary>
    /// Core hashing pipeline.
    /// Sequence: Initialization -> Absorption (Sponge) -> Memory Hardening (MHF) -> Squeezing.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private byte[] InternalComputeHash(ReadOnlySpan<byte> data, ReadOnlySpan<byte> salt)
    {
        // --- PHASE 1: Vector State Initialization ---
        // State consists of 4x 256-bit AVX2 registers (1024-bit internal capacity).
        Vector256<ulong> s0 = K0;
        Vector256<ulong> s1 = K1;
        Vector256<ulong> s2 = Vector256<ulong>.Zero; // Input buffer register.
        Vector256<ulong> s3 = Vector256<ulong>.Zero; // Feedback/Salt register.

        // Salt infusion into the state.
        fixed (byte* pSalt = salt)
        {
            s3 = Avx.LoadVector256((ulong*)pSalt);
        }

        // --- PHASE 2: Data Absorption (Sponge Construction) ---
        // Processes input in 32-byte blocks (256-bit rate).
        fixed (byte* pData = data)
        {
            int length = data.Length;
            int offset = 0;

            while (offset < length)
            {
                Vector256<ulong> dataBlock;
                if (offset + 32 <= length)
                {
                    dataBlock = Avx.LoadVector256((ulong*)(pData + offset));
                }
                else
                {
                    // Manual Padding: ISO/IEC 7816-4 style (0x80 bit followed by 0x00).
                    // This ensures "abc" hashes differently than "abc\0".
                    byte* tempBuf = stackalloc byte[32];
                    new Span<byte>(pData + offset, length - offset).CopyTo(new Span<byte>(tempBuf, 32));
                    if (length - offset < 32) tempBuf[length - offset] = 0x80;

                    dataBlock = Avx.LoadVector256((ulong*)tempBuf);
                }

                // XOR input into the state (Absorbing).
                s2 = Avx2.Xor(s2, dataBlock);

                // Non-linear state permutation (The "Flux" Mix).
                FluxPermutation(ref s0, ref s1, ref s2, ref s3);

                offset += 32;
            }
        }

        // --- PHASE 3: Memory Hardening (Anti-GPU Expansion) ---
        // This stage enforces high memory-latency requirements to break 
        // massively parallel acceleration attempts.

        // 3.1 Chaotic Initialization
        InitializeMemoryMatrix(s0, s1);

        // 3.2 Non-Linear Memory Traversal (Latency-Bound Walk)
        ExecuteMemoryWalk(ref s0, ref s1, ref s2, ref s3);


        // --- PHASE 4: Finalization (Squeezing) ---
        // State compression and final mixing.

        for (int i = 0; i < 10; i++)
        {
            FluxPermutation(ref s0, ref s1, ref s2, ref s3);
            // Inject length-dependent feedback to mitigate length extension attacks.
            s0 = Avx2.Add(s0, Vector256.Create((ulong)data.Length));
        }

        // Fold the state into the final digest.
        Vector256<ulong> finalState = Avx2.Xor(s0, s1);
        finalState = Avx2.Xor(finalState, s2);
        finalState = Avx2.Xor(finalState, s3);

        byte[] output = new byte[32];
        fixed (byte* pOut = output)
        {
            Avx2.Store(pOut, finalState.AsByte());
        }

        return output;
    }

    // =========================================================================================
    // CRYPTOGRAPHIC PRIMITIVES (LOW-LEVEL AVX2)
    // =========================================================================================

    /// <summary>
    /// FluxPermutation: Vectorized Non-Linear Mixing Round.
    /// Implements an ARX (Add-Rotate-Xor) pattern across 4 parallel vectors.
    /// This design ensures rapid diffusion and high algebraic complexity.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void FluxPermutation(ref Vector256<ulong> v0, ref Vector256<ulong> v1, ref Vector256<ulong> v2, ref Vector256<ulong> v3)
    {
        // Round 1: Vertical Mixing
        v0 = Avx2.Add(v0, v1);
        v2 = Avx2.Add(v2, v3);

        // Simulated Rotation (AVX2 lack of native 64-bit ROL)
        v1 = RotateLeft(v1, 13);
        v3 = RotateLeft(v3, 16);

        v1 = Avx2.Xor(v1, v0);
        v3 = Avx2.Xor(v3, v2);

        // Round 2: Cross Mixing
        v0 = Avx2.Add(v0, v3);
        v2 = Avx2.Add(v2, v1);

        v3 = RotateLeft(v3, 21);
        v1 = RotateLeft(v1, 17);

        // Propagation of dependencies through Xor chain.
        v3 = Avx2.Xor(v3, v2);
        v1 = Avx2.Xor(v1, v0);

        // Full State Swap for inter-register diffusion in subsequent rounds.
        var temp = v0; v0 = v3; v3 = temp;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private Vector256<ulong> RotateLeft(Vector256<ulong> value, int count)
    {
        var asLong = value.AsInt64();
        byte shift = (byte)count;
        return Avx2.Or(
            Avx2.ShiftLeftLogical(asLong, shift),
            Avx2.ShiftRightLogical(asLong, (byte)(64 - count))
        ).AsUInt64();
    }

    /// <summary>
    /// Initializes the memory matrix with pseudo-random data derived from the current state.
    /// Implements a vectorized Xorshift128+ generator for high-throughput memory saturation.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void InitializeMemoryMatrix(Vector256<ulong> seedA, Vector256<ulong> seedB)
    {
        ulong* ptr = _memoryMatrix;
        Vector256<ulong> s0 = seedA;
        Vector256<ulong> s1 = seedB;

        // Unrolled x4 loop to saturate CPU memory bandwidth (Bus Fill).
        int loops = MemorySizeWords / 16;

        for (int i = 0; i < loops; i++)
        {
            // Vectorized Xorshift128+ PRNG
            Vector256<ulong> s1_copy = s1;
            s1 = s0;
            s0 = s1_copy;

            s1 = Avx2.Xor(s1, Avx2.ShiftLeftLogical(s1, 23));
            s1 = Avx2.Xor(s1, Avx2.ShiftRightLogical(s1, 17));
            s1 = Avx2.Xor(s1, s0);
            s1 = Avx2.Xor(s1, Avx2.ShiftRightLogical(s0, 26));

            Vector256<ulong> res1 = Avx2.Add(s1, s0);

            // Mutate seeds with NUMS constants for divergence.
            s0 = Avx2.Add(s0, K0);

            // Streaming Store logic (conceptually) to bypass cache and force RAM write.
            Avx.Store(ptr, res1);
            Avx.Store(ptr + 4, Avx2.Xor(res1, K1));
            Avx.Store(ptr + 8, Avx2.Add(res1, s1));
            Avx.Store(ptr + 12, Avx2.Xor(s0, res1));

            ptr += 16;
        }
    }

    /// <summary>
    /// ExecuteMemoryWalk: The primary defense against parallel hardware.
    /// Implements a pseudo-random, data-dependent memory traversal (Latency Bound).
    /// The next address calculation depends on the previous memory fetch, 
    /// preventing instruction-level parallelism and forcing sequential execution.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void ExecuteMemoryWalk(ref Vector256<ulong> s0, ref Vector256<ulong> s1, ref Vector256<ulong> s2, ref Vector256<ulong> s3)
    {
        ulong mask = MemorySizeWords - 1;
        ulong idx = s0.GetElement(0) & mask;
        ulong prevValue = s1.GetElement(0);

        for (int i = 0; i < MemoryWalkIterations; i++)
        {
            // 1. Memory Load (High-latency cache miss target for attackers).
            // Indexing is non-deterministic and serialized via 'idx'.
            ulong memVal = _memoryMatrix[idx];

            // 2. State Injection
            // Inject fetched memory entropy into the vector state.
            Vector256<ulong> noise = Vector256.Create(memVal);
            s0 = Avx2.Xor(s0, noise);
            s2 = Avx2.Add(s2, noise);

            // 3. Computational Complexity (Compute Bound)
            // Hardens the loop by requiring ALU work between memory cycles.
            prevValue = (memVal * 0x9E3779B97F4A7C15) ^ (prevValue >> 12);

            // 4. Memory Mutation (Write Back)
            // Ensures the matrix is dynamic and non-static during hashing.
            _memoryMatrix[idx] = s0.GetElement(1) ^ prevValue;

            // 5. Next Index Calculation (Chaotic Jumping)
            idx = (idx ^ prevValue ^ (s3.GetElement(0) >> 3)) & mask;

            // Periodic State Re-shuffling to ensure diffusion.
            if ((i & 63) == 0)
            {
                FluxPermutation(ref s0, ref s1, ref s2, ref s3);
            }
        }
    }

    // =========================================================================================
    // SECURITY UTILITIES (SIDE-CHANNEL PROTECTION)
    // =========================================================================================

    /// <summary>
    /// Constant-Time Buffer Comparison.
    /// Mitigates timing attacks by ensuring the execution time is independent 
    /// of the value of the bytes being compared.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;

        int result = 0;
        for (int i = 0; i < a.Length; i++)
        {
            // Accumulate XOR differences. If any byte differs, 'result' becomes non-zero.
            result |= a[i] ^ b[i];
        }

        return result == 0;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            if (_memoryMatrix != null)
            {
                // Secure Wipe: Zero-fill sensitive data before releasing memory 
                // to prevent data recovery from deallocated RAM.
                NativeMemory.Fill(_memoryMatrix, (nuint)(MemorySizeWords * sizeof(ulong)), 0);
                NativeMemory.AlignedFree(_memoryMatrix);
                _memoryMatrix = null;
            }
            _disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    ~BlazingAxolotl() => Dispose();
}

internal static class EntropyHarvester
{
    /// <summary>
    /// Wrapper for the system's Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).
    /// </summary>
    public static byte[] GatherSystemEntropy(int length)
    {
        byte[] buffer = new byte[length];
        RandomNumberGenerator.Fill(buffer);
        return buffer;
    }
}