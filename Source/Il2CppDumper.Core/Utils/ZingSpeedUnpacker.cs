// Source/Il2CppDumper.Core/Utils/ZingSpeedUnpacker.cs
// C# / .NET 10 / Static multi-section (#U#I#N#F#P#A#F#) ELF and 0x12724394 global-metadata.dat decryptor for ZingSpeed Mobile
#nullable enable
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Il2CppDumper
{
    public sealed class PackedSectionInfo
    {
        public string Name { get; init; } = "";
        public uint VirtualAddress { get; init; }
        public uint FileOffset { get; init; }
        public uint Size { get; init; }
        public uint Mode { get; init; }
        public int AlignedOffset { get; init; }
        public int FullBlockCount { get; init; }
        public int TailXorBytes { get; init; }
    }

    public sealed class ElfUnpackResult
    {
        public byte[] UnpackedBytes { get; init; } = Array.Empty<byte>();
        public string Base64Key { get; init; } = "";
        public uint Seed { get; init; }
        public byte XorKey { get; init; }
        public uint PermutationKey { get; init; }
        public string PermSource { get; init; } = "";
        public IReadOnlyList<PackedSectionInfo> Sections { get; init; } = Array.Empty<PackedSectionInfo>();
    }

    public sealed class MetadataUnpackResult
    {
        public byte[] UnpackedBytes { get; init; } = Array.Empty<byte>();
        public uint OriginalMagic { get; init; }
        public uint Seed { get; init; }
        public byte XorKey { get; init; }
        public string SeedSource { get; init; } = "";
        public int RestoredVersion { get; init; }
        public int TailXorBytes { get; init; }
    }

    public static class ZingSpeedUnpacker
    {
        private const uint PlainMetadataMagic = 0xFAB11BAFu;
        private const uint KnownEncryptedMetadataMagic = 0x12724394u;
        private const uint KnownMetadataSeed = 0xD96603C0u;
        private const int SectionEntryStride = 0x34;
        private const int AesRegionBytes = 0x4000;
        private const int AesChunkBytes = 0x800;
        private const int BlockStrideBytes = 0x10000;
        private const int PageBlockSize = 0x4000;

        private static readonly byte[] ElfMarker = Encoding.ASCII.GetBytes("#U#I#N#F#P#A#F#\0");
        private static readonly byte[] UnpackedElfMarker = Encoding.ASCII.GetBytes("#U#N#P#A#C#K#D#\0");
        private static readonly byte[] InnerMarker = Encoding.ASCII.GetBytes("*U*I*N*F*P*A*F*\0");
        private static readonly byte[] AnortTxyAnchor = Encoding.ASCII.GetBytes("Txy*#xP?@xxP6~C\0");

        public static bool IsElfPacked(byte[] il2cppBytes)
        {
            return il2cppBytes != null && il2cppBytes.Length > 0x4000 && FindPatternReverse(il2cppBytes, ElfMarker) >= 0;
        }

        public static bool IsMetadataPacked(byte[] metadataBytes)
        {
            if (metadataBytes == null || metadataBytes.Length < 0x5000)
                return false;
            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(metadataBytes);
            return magic != PlainMetadataMagic && magic == KnownEncryptedMetadataMagic;
        }

        public static ElfUnpackResult UnpackElf(byte[] il2cppBytes, byte[]? anortBytes = null)
        {
            if (il2cppBytes == null)
                throw new ArgumentNullException(nameof(il2cppBytes));

            int markerOff = FindPatternReverse(il2cppBytes, ElfMarker);
            if (markerOff < 0)
                throw new InvalidDataException("Missing #U#I#N#F#P#A#F# stub marker in libil2cpp.so.");

            var parsedSections = ParseStubSections(il2cppBytes, markerOff);
            if (parsedSections.Count == 0)
                throw new InvalidDataException("No valid packed section entries found after #U#I#N#F#P#A#F# marker.");

            string b64 = ExtractStubBase64(il2cppBytes, markerOff);
            byte[] rawKey = Convert.FromBase64String(b64);
            if (rawKey.Length < 20)
                throw new InvalidDataException($"Decoded key token length {rawKey.Length} < 20 bytes.");

            uint w1 = BinaryPrimitives.ReadUInt32BigEndian(rawKey.AsSpan(4, 4));
            uint w4 = BinaryPrimitives.ReadUInt32BigEndian(rawKey.AsSpan(16, 4));
            uint seed = w1 ^ w4;
            byte xorKey = DeriveXorKey(seed);

            byte[] aesKey = Encoding.ASCII.GetBytes($"{seed:x8}{seed:x8}");
            byte[] iv = BuildSequentialIv();

            byte[] working = (byte[])il2cppBytes.Clone();

            // Decrypt AES headers + apply stride XOR for every protected section before resolving permutation.
            var alignedRegions = new List<(string Name, uint Vaddr, uint RawOff, uint RawSz, uint Mode, int Aligned, int Rem, int FullStrides, int TailBytes)>();
            foreach (var sec in parsedSections)
            {
                if (sec.Size <= BlockStrideBytes)
                    continue;

                int skip = 0x2000 - (int)(sec.FileOffset & 0xFFFu);
                if (skip <= 0 || skip >= (int)sec.Size)
                    continue;

                long alignedLong = (long)sec.FileOffset + skip;
                long remLong = (long)sec.Size - skip;
                if (alignedLong + remLong > working.Length || remLong <= BlockStrideBytes)
                    continue;

                int aligned = (int)alignedLong;
                int rem = (int)remLong;

                DecryptAesChunks(working, aligned, Math.Min(AesRegionBytes, rem), aesKey, iv);

                int strideBase = aligned + (sec.Mode == 1 ? BlockStrideBytes : AesRegionBytes);
                int strideRem = rem - (sec.Mode == 1 ? BlockStrideBytes : AesRegionBytes);
                if (strideRem <= 0)
                    continue;

                int fullStrides = strideRem / BlockStrideBytes;
                for (int fp = 0; fp < fullStrides; fp++)
                {
                    int boff = strideBase + fp * BlockStrideBytes;
                    XorRegion(working, boff, PageBlockSize, xorKey);
                }

                int tailStart = fullStrides * BlockStrideBytes;
                int tailBytes = 0;
                if (tailStart < strideRem)
                {
                    tailBytes = strideRem - tailStart;
                    XorRegion(working, strideBase + tailStart, tailBytes, xorKey);
                }

                alignedRegions.Add((sec.Name, sec.VirtualAddress, sec.FileOffset, sec.Size, sec.Mode, aligned, rem, fullStrides, tailBytes));
            }

            uint perm = 0;
            string permSource = "none";
            bool needPerm = alignedRegions.Any(r => r.Mode == 1 && r.FullStrides >= 8);
            if (needPerm)
            {
                if (TryExtractPermutationFromAnort(anortBytes, out perm))
                {
                    permSource = "libanort.so Txy+0x60";
                }
                else
                {
                    var permCandidate = alignedRegions.FirstOrDefault(r => r.Mode == 1 && r.FullStrides >= 8);
                    int addr2 = permCandidate.Aligned + BlockStrideBytes;
                    if (!TryDeducePermutation(working, addr2, permCandidate.FullStrides, out perm))
                        throw new InvalidDataException("Failed to extract or deduce 8-block permutation key.");
                    permSource = $"boundary solver ({permCandidate.Name})";
                }

                int[] nibbles = UnpackPermNibbles(perm);
                byte[] blockScratch = new byte[8 * PageBlockSize];
                foreach (var reg in alignedRegions.Where(r => r.Mode == 1))
                {
                    int addr2 = reg.Aligned + BlockStrideBytes;
                    int grpCount = reg.FullStrides / 8;
                    for (int g = 0; g < grpCount; g++)
                    {
                        int gbase = addr2 + g * 8 * BlockStrideBytes;
                        for (int i = 0; i < 8; i++)
                        {
                            Buffer.BlockCopy(working, gbase + i * BlockStrideBytes, blockScratch, i * PageBlockSize, PageBlockSize);
                        }
                        for (int i = 0; i < 8; i++)
                        {
                            int dstIdx = nibbles[i];
                            Buffer.BlockCopy(blockScratch, i * PageBlockSize, working, gbase + dstIdx * BlockStrideBytes, PageBlockSize);
                        }
                    }
                }
            }

            // Mark the cloned image as unpacked so subsequent passes (--binary / DumpRunner) are idempotent.
            Buffer.BlockCopy(UnpackedElfMarker, 0, working, markerOff, UnpackedElfMarker.Length);

            var outSections = alignedRegions.Select(r => new PackedSectionInfo
            {
                Name = r.Name,
                VirtualAddress = r.Vaddr,
                FileOffset = r.RawOff,
                Size = r.RawSz,
                Mode = r.Mode,
                AlignedOffset = r.Aligned,
                FullBlockCount = r.FullStrides,
                TailXorBytes = r.TailBytes
            }).ToList();

            return new ElfUnpackResult
            {
                UnpackedBytes = working,
                Base64Key = b64,
                Seed = seed,
                XorKey = xorKey,
                PermutationKey = perm,
                PermSource = permSource,
                Sections = outSections
            };
        }

        public static MetadataUnpackResult UnpackMetadata(byte[] metadataBytes, byte[]? anortBytes = null)
        {
            if (metadataBytes == null)
                throw new ArgumentNullException(nameof(metadataBytes));
            if (metadataBytes.Length < 0x5000)
                throw new InvalidDataException("global-metadata.dat is too small.");

            uint origMagic = BinaryPrimitives.ReadUInt32LittleEndian(metadataBytes);
            if (origMagic == PlainMetadataMagic)
            {
                return new MetadataUnpackResult
                {
                    UnpackedBytes = metadataBytes,
                    OriginalMagic = origMagic,
                    Seed = 0,
                    XorKey = 0,
                    SeedSource = "plain",
                    RestoredVersion = BinaryPrimitives.ReadInt32LittleEndian(metadataBytes.AsSpan(4, 4))
                };
            }

            uint seed;
            string seedSource;
            if (TryExtractMetadataSeedFromAnort(anortBytes, origMagic, out seed))
            {
                seedSource = "libanort.so Thumb2";
            }
            else if (origMagic == KnownEncryptedMetadataMagic)
            {
                seed = KnownMetadataSeed;
                seedSource = "fallback (0x12724394)";
            }
            else
            {
                throw new InvalidDataException($"Unsupported encrypted metadata magic 0x{origMagic:x8}.");
            }

            byte xorKey = DeriveXorKey(seed);
            byte[] aesKey = Encoding.ASCII.GetBytes($"{seed:x8}{seed:x8}");
            byte[] iv = BuildSequentialIv();

            byte[] working = (byte[])metadataBytes.Clone();
            int len = working.Length;

            // libanort.so 0x118670: [0x0008..0x1000) XOR, [0x1000..0x5000) AES-128-CBC (8x0x800), [0x11000..) stride XOR + full tail XOR.
            if (len < 0x100000)
            {
                int aesLen = Math.Min(AesRegionBytes, len - 8);
                DecryptAesChunks(working, 8, aesLen & ~0xF, aesKey, iv);
                int xorLen = len - (8 + aesLen);
                if (xorLen > 0)
                    XorRegion(working, 8 + aesLen, xorLen, xorKey);
            }
            else
            {
                XorRegion(working, 8, 0x1000 - 8, xorKey);
                DecryptAesChunks(working, 0x1000, AesRegionBytes, aesKey, iv);
            }

            int off = 0x11000;
            while (len - off >= BlockStrideBytes)
            {
                XorRegion(working, off, PageBlockSize, xorKey);
                off += BlockStrideBytes;
            }
            int tailBytes = 0;
            if (off < len)
            {
                tailBytes = len - off;
                XorRegion(working, off, tailBytes, xorKey);
            }

            uint firstTblOffset = BinaryPrimitives.ReadUInt32LittleEndian(working.AsSpan(8, 4));
            if (firstTblOffset < 0x80 || firstTblOffset > 0x400)
                throw new InvalidDataException($"Decrypted metadata header validation failed (stringLiteralOffset=0x{firstTblOffset:x}).");

            int version = firstTblOffset >= 0x108 ? 24 : 23;
            BinaryPrimitives.WriteUInt32LittleEndian(working.AsSpan(0, 4), PlainMetadataMagic);
            BinaryPrimitives.WriteInt32LittleEndian(working.AsSpan(4, 4), version);

            return new MetadataUnpackResult
            {
                UnpackedBytes = working,
                OriginalMagic = origMagic,
                Seed = seed,
                XorKey = xorKey,
                SeedSource = seedSource,
                RestoredVersion = version,
                TailXorBytes = tailBytes
            };
        }

        private static List<(string Name, uint VirtualAddress, uint FileOffset, uint Size, uint Mode)> ParseStubSections(byte[] il2cppBytes, int markerOff)
        {
            var result = new List<(string, uint, uint, uint, uint)>();
            int pos = markerOff + 0x14;
            int limit = Math.Min(il2cppBytes.Length - SectionEntryStride, markerOff + 0x1A0);
            while (pos <= limit)
            {
                if (il2cppBytes[pos] == 0)
                    break;
                string name = ReadNullString(il2cppBytes, pos, 16);
                if (name.Length == 0 || name.Any(c => c < 0x21 || c > 0x7E))
                    break;
                uint vaddr = BinaryPrimitives.ReadUInt32LittleEndian(il2cppBytes.AsSpan(pos + 0x10, 4));
                uint foff = BinaryPrimitives.ReadUInt32LittleEndian(il2cppBytes.AsSpan(pos + 0x14, 4));
                uint size = BinaryPrimitives.ReadUInt32LittleEndian(il2cppBytes.AsSpan(pos + 0x18, 4));
                uint mode = BinaryPrimitives.ReadUInt32LittleEndian(il2cppBytes.AsSpan(pos + 0x30, 4));
                if (size > 0 && (long)foff + size <= il2cppBytes.Length && (mode == 1 || mode == 2))
                {
                    result.Add((name, vaddr, foff, size, mode));
                }
                pos += SectionEntryStride;
            }
            return result;
        }

        private static string ExtractStubBase64(byte[] il2cppBytes, int markerOff)
        {
            int searchStart = markerOff + 0x180;
            int innerOff = FindPatternForward(il2cppBytes, InnerMarker, markerOff, 0x220);
            if (innerOff >= 0)
            {
                searchStart = innerOff + InnerMarker.Length;
            }
            int limit = Math.Min(il2cppBytes.Length, markerOff + 0x300);
            while (searchStart < limit && il2cppBytes[searchStart] == 0)
                searchStart++;

            while (searchStart < limit)
            {
                string cand = ReadNullString(il2cppBytes, searchStart, 96);
                if (IsLikelyBase64Token(cand))
                    return cand;
                searchStart++;
            }
            throw new InvalidDataException("Base64 key token not found after #U#I#N#F#P#A#F# stub.");
        }

        private static bool IsLikelyBase64Token(string s)
        {
            if (s.Length < 16 || s.Length > 64 || (s.Length % 4) != 0)
                return false;
            foreach (char c in s)
            {
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
                if (!ok) return false;
            }
            try
            {
                return Convert.FromBase64String(s).Length >= 20;
            }
            catch
            {
                return false;
            }
        }

        private static bool TryExtractMetadataSeedFromAnort(byte[]? anortBytes, uint targetMagic, out uint seed)
        {
            seed = 0;
            if (anortBytes == null || anortBytes.Length < 0x1000)
                return false;

            ushort wantLo = (ushort)(targetMagic & 0xFFFF);
            ushort wantHi = (ushort)(targetMagic >> 16);

            // Thumb-2 MOVW (11110 i 100100 imm4 | 0 imm3 rd imm8) + nearby MOVT (11110 i 101100 imm4 | 0 imm3 rd imm8)
            for (int off = 0; off + 16 < anortBytes.Length; off += 2)
            {
                if (!TryDecodeThumb2Movwt(anortBytes, off, out bool isMovt1, out int rd1, out ushort imm1) || isMovt1 || imm1 != wantLo)
                    continue;
                if (!TryDecodeThumb2Movwt(anortBytes, off + 4, out bool isMovt2, out int rd2, out ushort imm2) || !isMovt2 || rd2 != rd1 || imm2 != wantHi)
                    continue;

                int scanEnd = Math.Min(anortBytes.Length - 8, off + 0x120);
                for (int k = off + 8; k < scanEnd; k += 2)
                {
                    if (!TryDecodeThumb2Movwt(anortBytes, k, out bool m1, out int sr1, out ushort slo) || m1 || sr1 != 2)
                        continue;
                    if (!TryDecodeThumb2Movwt(anortBytes, k + 4, out bool m2, out int sr2, out ushort shi) || !m2 || sr2 != 2)
                        continue;
                    seed = ((uint)shi << 16) | slo;
                    return seed != 0;
                }
            }
            return false;
        }

        private static bool TryDecodeThumb2Movwt(byte[] code, int offset, out bool isMovt, out int rd, out ushort imm16)
        {
            isMovt = false;
            rd = 0;
            imm16 = 0;
            ushort hw1 = BinaryPrimitives.ReadUInt16LittleEndian(code.AsSpan(offset, 2));
            ushort hw2 = BinaryPrimitives.ReadUInt16LittleEndian(code.AsSpan(offset + 2, 2));
            if ((hw1 & 0xFB70) != 0xF240 || (hw2 & 0x8000) != 0)
                return false;
            isMovt = ((hw1 >> 7) & 1) == 1;
            int imm4 = hw1 & 0xF;
            int i = (hw1 >> 10) & 1;
            int imm3 = (hw2 >> 12) & 7;
            rd = (hw2 >> 8) & 0xF;
            int imm8 = hw2 & 0xFF;
            imm16 = (ushort)((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8);
            return true;
        }

        private static bool TryExtractPermutationFromAnort(byte[]? anortBytes, out uint perm)
        {
            perm = 0;
            if (anortBytes == null || anortBytes.Length < 0x100)
                return false;

            int anchorOff = FindPatternReverse(anortBytes, AnortTxyAnchor);
            if (anchorOff < 0 || anchorOff + 0x64 > anortBytes.Length)
                return false;

            uint candidate = BinaryPrimitives.ReadUInt32LittleEndian(anortBytes.AsSpan(anchorOff + 0x60, 4));
            if (!IsValidNibblePermutation(candidate))
                return false;

            perm = candidate;
            return true;
        }

        private static bool IsValidNibblePermutation(uint value)
        {
            int mask = 0;
            for (int i = 0; i < 8; i++)
            {
                int digit = (int)((value >> (i * 4)) & 0xF);
                if (digit >= 8) return false;
                mask |= 1 << digit;
            }
            return mask == 0xFF;
        }

        private static int[] UnpackPermNibbles(uint perm)
        {
            int[] nibbles = new int[8];
            for (int i = 0; i < 8; i++)
                nibbles[i] = (int)((perm >> (28 - i * 4)) & 0xF);
            return nibbles;
        }

        private static byte DeriveXorKey(uint seed)
        {
            byte xorKey = (byte)((seed >> 16) & 0xFF);
            return xorKey == 0 ? (byte)0x87 : xorKey;
        }

        private static byte[] BuildSequentialIv()
        {
            byte[] iv = new byte[16];
            for (int i = 0; i < 16; i++)
                iv[i] = (byte)(i + 2);
            return iv;
        }

        private static void DecryptAesChunks(byte[] buffer, int offset, int length, byte[] aesKey, byte[] iv)
        {
            if (length <= 0) return;
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.Key = aesKey;
            aes.IV = iv;

            int done = 0;
            while (done + 16 <= length)
            {
                int chunk = Math.Min(AesChunkBytes, length - done);
                chunk &= ~0xF;
                if (chunk == 0) break;
                using var decryptor = aes.CreateDecryptor(aesKey, iv);
                byte[] plain = decryptor.TransformFinalBlock(buffer, offset + done, chunk);
                Buffer.BlockCopy(plain, 0, buffer, offset + done, chunk);
                done += chunk;
            }
        }

        private static void XorRegion(byte[] buffer, int offset, int length, byte key)
        {
            int end = offset + length;
            for (int i = offset; i < end; i++)
                buffer[i] ^= key;
        }

        private static bool TryDeducePermutation(byte[] data, int addr2, int fullStrides, out uint perm)
        {
            perm = 0;
            int grpCount = Math.Min(8, fullStrides / 8);
            if (grpCount == 0) return false;

            long[,] score = new long[8, 8];
            for (int g = 0; g < grpCount; g++)
            {
                int gbase = addr2 + g * 8 * BlockStrideBytes;
                for (int src = 0; src < 8; src++)
                {
                    int srcOff = gbase + src * BlockStrideBytes;
                    for (int dst = 0; dst < 8; dst++)
                    {
                        int dstOff = gbase + dst * BlockStrideBytes;
                        score[src, dst] += ScoreBoundaryFit(data, srcOff, dstOff);
                    }
                }
            }

            long bestScore = long.MinValue;
            uint bestPerm = 0;
            bool[] used = new bool[8];
            int[] current = new int[8];

            void Search(int depth, long acc)
            {
                if (depth == 8)
                {
                    if (acc > bestScore)
                    {
                        bestScore = acc;
                        uint p = 0;
                        for (int i = 0; i < 8; i++)
                            p = (p << 4) | (uint)current[i];
                        bestPerm = p;
                    }
                    return;
                }
                for (int dst = 0; dst < 8; dst++)
                {
                    if (used[dst]) continue;
                    used[dst] = true;
                    current[depth] = dst;
                    Search(depth + 1, acc + score[depth, dst]);
                    used[dst] = false;
                }
            }

            Search(0, 0);
            if (!IsValidNibblePermutation(bestPerm))
                return false;
            perm = bestPerm;
            return true;
        }

        private static long ScoreBoundaryFit(byte[] data, int srcOff, int dstOff)
        {
            long s = 0;
            if (dstOff >= 16)
            {
                byte before = data[dstOff - 1];
                byte head = data[srcOff];
                if (IsAsciiIdentChar(before) && IsAsciiIdentChar(head)) s += 50;
                else if (before == 0 && IsAsciiIdentChar(head)) s += 15;
                else if (IsAsciiIdentChar(before) ^ IsAsciiIdentChar(head)) s -= 25;

                uint uBefore = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(dstOff - 4, 4));
                uint uHead = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(srcOff, 4));
                if (uBefore < 0x100000 && uHead < 0x100000)
                {
                    long diff = (long)uHead - (long)uBefore;
                    if (diff >= -64 && diff <= 64) s += 20;
                    uint uBefore16 = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(dstOff - 16, 4));
                    if (uHead == uBefore16 + 1) s += 120;
                }
            }
            if (dstOff + PageBlockSize + 16 <= data.Length)
            {
                byte tail = data[srcOff + PageBlockSize - 1];
                byte after = data[dstOff + PageBlockSize];
                if (IsAsciiIdentChar(tail) && IsAsciiIdentChar(after)) s += 50;
                else if (tail == 0 && IsAsciiIdentChar(after)) s += 15;
                else if (IsAsciiIdentChar(tail) ^ IsAsciiIdentChar(after)) s -= 25;

                uint uTail = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(srcOff + PageBlockSize - 4, 4));
                uint uAfter = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(dstOff + PageBlockSize, 4));
                if (uTail < 0x100000 && uAfter < 0x100000)
                {
                    long diff = (long)uAfter - (long)uTail;
                    if (diff >= -64 && diff <= 64) s += 20;
                    uint uTail16 = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(srcOff + PageBlockSize - 16, 4));
                    if (uAfter == uTail16 + 1) s += 120;
                }
            }
            return s;
        }

        private static bool IsAsciiIdentChar(byte b)
        {
            return (b >= (byte)'A' && b <= (byte)'Z')
                || (b >= (byte)'a' && b <= (byte)'z')
                || (b >= (byte)'0' && b <= (byte)'9')
                || b == (byte)'_' || b == (byte)'.' || b == (byte)':';
        }

        private static int FindPatternReverse(byte[] haystack, byte[] needle)
        {
            int max = haystack.Length - needle.Length;
            for (int i = max; i >= 0; i--)
            {
                if (haystack[i] != needle[0]) continue;
                bool match = true;
                for (int j = 1; j < needle.Length; j++)
                {
                    if (haystack[i + j] != needle[j])
                    {
                        match = false;
                        break;
                    }
                }
                if (match) return i;
            }
            return -1;
        }

        private static int FindPatternForward(byte[] haystack, byte[] needle, int start, int maxSpan)
        {
            int end = Math.Min(haystack.Length - needle.Length, start + maxSpan);
            for (int i = Math.Max(0, start); i <= end; i++)
            {
                if (haystack[i] != needle[0]) continue;
                bool match = true;
                for (int j = 1; j < needle.Length; j++)
                {
                    if (haystack[i + j] != needle[j])
                    {
                        match = false;
                        break;
                    }
                }
                if (match) return i;
            }
            return -1;
        }

        private static string ReadNullString(byte[] data, int offset, int maxLen)
        {
            int limit = Math.Min(data.Length, offset + maxLen);
            int end = offset;
            while (end < limit && data[end] != 0) end++;
            return Encoding.ASCII.GetString(data, offset, end - offset);
        }
    }
}
