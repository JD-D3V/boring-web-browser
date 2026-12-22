package main

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
)

// MaxScryptMemoryBytes matches boring::folder_copy::kMaxScryptMemoryBytes (64 MiB).
const MaxScryptMemoryBytes uint64 = 64 * 1024 * 1024

var (
	// ErrInvalidScryptParams indicates out-of-range RFC 7914 scrypt parameters.
	ErrInvalidScryptParams = errors.New("invalid scrypt parameters")
	// ErrScryptMemoryLimit indicates scrypt memory usage exceeds the 64 MiB cap.
	ErrScryptMemoryLimit = errors.New("scrypt memory limit exceeded")
)

const scryptPRMax = (1 << 30) - 1

// deriveScryptKey derives a key using RFC 7914 scrypt with HMAC-SHA256.
// It enforces the exact memory bound checked by BoringSSL EVP_PBE_scrypt
// (128 * r * (N + p + 1) <= maxMem) and scrubs intermediate buffers on return.
func deriveScryptKey(password, salt []byte, n, r, p, keyLen int, maxMem uint64) ([]byte, error) {
	if n < 2 || n&(n-1) != 0 {
		return nil, ErrInvalidScryptParams
	}
	if r <= 0 || p <= 0 || keyLen <= 0 {
		return nil, ErrInvalidScryptParams
	}
	if uint64(p) > uint64(scryptPRMax)/uint64(r) {
		return nil, ErrInvalidScryptParams
	}
	if uint64(n) > uint64(1)<<32 {
		return nil, ErrInvalidScryptParams
	}
	if 16*r <= 63 && uint64(n) >= uint64(1)<<(16*r) {
		return nil, ErrInvalidScryptParams
	}
	if maxMem == 0 {
		maxMem = MaxScryptMemoryBytes
	}

	// Match BoringSSL EVP_PBE_scrypt: B (p blocks), T (1 block), V (N blocks),
	// where each scrypt block is 128 * r bytes.
	blockBytes := uint64(128) * uint64(r)
	maxBlocks := maxMem / blockBytes
	if maxBlocks < uint64(p)+1 || maxBlocks-uint64(p)-1 < uint64(n) {
		return nil, ErrScryptMemoryLimit
	}

	bLen := p * 128 * r
	b, err := pbkdf2.Key(sha256.New, string(password), salt, 1, bLen)
	if err != nil {
		return nil, err
	}
	defer clear(b)

	wordsPerBlock := 32 * r
	v := make([]uint32, n*wordsPerBlock)
	defer clear(v)
	xy := make([]uint32, 2*wordsPerBlock)
	defer clear(xy)

	for i := 0; i < p; i++ {
		off := i * 128 * r
		scryptROMix(b[off:off+128*r], v, xy, n, r)
	}

	return pbkdf2.Key(sha256.New, string(password), b, 1, keyLen)
}

func scryptROMix(block []byte, v, xy []uint32, n, r int) {
	wordsPerBlock := 32 * r
	x := xy[:wordsPerBlock]
	y := xy[wordsPerBlock:]

	for i := 0; i < wordsPerBlock; i++ {
		x[i] = binary.LittleEndian.Uint32(block[i*4:])
	}

	for i := 0; i < n; i++ {
		copy(v[i*wordsPerBlock:(i+1)*wordsPerBlock], x)
		scryptBlockMix(x, y, r)
		x, y = y, x
	}

	mask := uint64(n - 1)
	lastChunk := (2*r - 1) * 16
	for i := 0; i < n; i++ {
		jVal := uint64(x[lastChunk]) | (uint64(x[lastChunk+1]) << 32)
		j := int(jVal & mask)
		vj := v[j*wordsPerBlock : (j+1)*wordsPerBlock]
		for k := 0; k < wordsPerBlock; k++ {
			x[k] ^= vj[k]
		}
		scryptBlockMix(x, y, r)
		x, y = y, x
	}

	for i := 0; i < wordsPerBlock; i++ {
		binary.LittleEndian.PutUint32(block[i*4:], x[i])
	}
}

func scryptBlockMix(b, y []uint32, r int) {
	var x [16]uint32
	copy(x[:], b[(2*r-1)*16:2*r*16])

	for i := 0; i < 2*r; i++ {
		chunk := b[i*16 : (i+1)*16]
		for k := 0; k < 16; k++ {
			x[k] ^= chunk[k]
		}
		salsa208Core(&x)
		if i&1 == 0 {
			copy(y[(i/2)*16:], x[:])
		} else {
			copy(y[(r+i/2)*16:], x[:])
		}
	}
}

func salsa208Core(in *[16]uint32) {
	x := *in
	for i := 0; i < 4; i++ {
		// Column round.
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)

		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)

		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)

		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)

		// Row round.
		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)

		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)

		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)

		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for i := 0; i < 16; i++ {
		in[i] += x[i]
	}
}
