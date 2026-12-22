package main

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	chacha20KeySize   = 32
	chacha20NonceSize = 12
	poly1305TagSize   = 16
)

var (
	errChaCha20BadKey   = errors.New("chacha20poly1305: bad key length")
	errChaCha20AuthFail = errors.New("chacha20poly1305: message authentication failed")
)

// chacha20Poly1305 implements RFC 8439 AEAD_CHACHA20_POLY1305 with pure Go
// stdlib primitives and constant-time Poly1305 authentication.
type chacha20Poly1305 struct {
	key [chacha20KeySize]byte
}

func newChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != chacha20KeySize {
		return nil, errChaCha20BadKey
	}
	c := &chacha20Poly1305{}
	copy(c.key[:], key)
	return c, nil
}

func (c *chacha20Poly1305) NonceSize() int { return chacha20NonceSize }

func (c *chacha20Poly1305) Overhead() int { return poly1305TagSize }

func (c *chacha20Poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != chacha20NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	if uint64(len(plaintext)) > (uint64(1)<<38)-64 {
		panic("chacha20poly1305: plaintext too large")
	}

	var polyKey [32]byte
	defer clear(polyKey[:])
	chacha20BlockKeystream(c.key[:], nonce, 0, polyKey[:])

	ret, out := sliceForAppend(dst, len(plaintext)+poly1305TagSize)
	ciphertext := out[:len(plaintext)]
	tagOut := out[len(plaintext):]

	chacha20XORKeyStream(ciphertext, plaintext, c.key[:], nonce, 1)

	var tag [poly1305TagSize]byte
	poly1305AEADTag(&tag, &polyKey, additionalData, ciphertext)
	copy(tagOut, tag[:])
	return ret
}

func (c *chacha20Poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != chacha20NonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	if len(ciphertext) < poly1305TagSize {
		return nil, errChaCha20AuthFail
	}
	ctLen := len(ciphertext) - poly1305TagSize
	if uint64(ctLen) > (uint64(1)<<38)-64 {
		return nil, errChaCha20AuthFail
	}

	ct := ciphertext[:ctLen]
	tag := ciphertext[ctLen:]

	var polyKey [32]byte
	defer clear(polyKey[:])
	chacha20BlockKeystream(c.key[:], nonce, 0, polyKey[:])

	var expectedTag [poly1305TagSize]byte
	poly1305AEADTag(&expectedTag, &polyKey, additionalData, ct)
	if subtle.ConstantTimeCompare(tag, expectedTag[:]) != 1 {
		return nil, errChaCha20AuthFail
	}

	ret, out := sliceForAppend(dst, ctLen)
	chacha20XORKeyStream(out, ct, c.key[:], nonce, 1)
	return ret, nil
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

func chacha20Block(key, nonce []byte, counter uint32) [64]byte {
	const (
		c0 = 0x61707865
		c1 = 0x3320646e
		c2 = 0x79622d32
		c3 = 0x6b206574
	)
	var initState [16]uint32
	initState[0] = c0
	initState[1] = c1
	initState[2] = c2
	initState[3] = c3
	for i := 0; i < 8; i++ {
		initState[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	initState[12] = counter
	initState[13] = binary.LittleEndian.Uint32(nonce[0:4])
	initState[14] = binary.LittleEndian.Uint32(nonce[4:8])
	initState[15] = binary.LittleEndian.Uint32(nonce[8:12])

	x := initState
	for i := 0; i < 10; i++ {
		// Column rounds.
		chacha20QuarterRound(&x[0], &x[4], &x[8], &x[12])
		chacha20QuarterRound(&x[1], &x[5], &x[9], &x[13])
		chacha20QuarterRound(&x[2], &x[6], &x[10], &x[14])
		chacha20QuarterRound(&x[3], &x[7], &x[11], &x[15])
		// Diagonal rounds.
		chacha20QuarterRound(&x[0], &x[5], &x[10], &x[15])
		chacha20QuarterRound(&x[1], &x[6], &x[11], &x[12])
		chacha20QuarterRound(&x[2], &x[7], &x[8], &x[13])
		chacha20QuarterRound(&x[3], &x[4], &x[9], &x[14])
	}

	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], x[i]+initState[i])
	}
	return out
}

func chacha20QuarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 16)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 12)
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 8)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 7)
}

func chacha20BlockKeystream(key, nonce []byte, counter uint32, dst []byte) {
	blk := chacha20Block(key, nonce, counter)
	copy(dst, blk[:])
	clear(blk[:])
}

func chacha20XORKeyStream(dst, src, key, nonce []byte, counter uint32) {
	for offset := 0; offset < len(src); offset += 64 {
		blk := chacha20Block(key, nonce, counter)
		counter++
		n := len(src) - offset
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[offset+i] = src[offset+i] ^ blk[i]
		}
		clear(blk[:])
	}
}

// poly1305State computes a constant-time RFC 8439 Poly1305 authenticator using
// 5x26-bit limb arithmetic modulo 2^130 - 5.
type poly1305State struct {
	r0, r1, r2, r3, r4 uint64
	s1, s2, s3, s4     uint64
	h0, h1, h2, h3, h4 uint64
	pad                [4]uint32
	buf                [16]byte
	bufLen             int
}

func (p *poly1305State) init(key *[32]byte) {
	var r [16]byte
	copy(r[:], key[:16])
	// Clamp r per RFC 8439 Section 2.5.
	r[3] &= 15
	r[7] &= 15
	r[11] &= 15
	r[15] &= 15
	r[4] &= 252
	r[8] &= 252
	r[12] &= 252

	t0 := binary.LittleEndian.Uint32(r[0:4])
	t1 := binary.LittleEndian.Uint32(r[4:8])
	t2 := binary.LittleEndian.Uint32(r[8:12])
	t3 := binary.LittleEndian.Uint32(r[12:16])

	p.r0 = uint64(t0 & 0x03ffffff)
	p.r1 = uint64(((t0 >> 26) | (t1 << 6)) & 0x03ffffff)
	p.r2 = uint64(((t1 >> 20) | (t2 << 12)) & 0x03ffffff)
	p.r3 = uint64(((t2 >> 14) | (t3 << 18)) & 0x03ffffff)
	p.r4 = uint64((t3 >> 8) & 0x03ffffff)

	p.s1 = p.r1 * 5
	p.s2 = p.r2 * 5
	p.s3 = p.r3 * 5
	p.s4 = p.r4 * 5

	p.pad[0] = binary.LittleEndian.Uint32(key[16:20])
	p.pad[1] = binary.LittleEndian.Uint32(key[20:24])
	p.pad[2] = binary.LittleEndian.Uint32(key[24:28])
	p.pad[3] = binary.LittleEndian.Uint32(key[28:32])
}

func (p *poly1305State) block(blk []byte, hibit uint64) {
	t0 := binary.LittleEndian.Uint32(blk[0:4])
	t1 := binary.LittleEndian.Uint32(blk[4:8])
	t2 := binary.LittleEndian.Uint32(blk[8:12])
	t3 := binary.LittleEndian.Uint32(blk[12:16])

	p.h0 += uint64(t0 & 0x03ffffff)
	p.h1 += uint64(((t0 >> 26) | (t1 << 6)) & 0x03ffffff)
	p.h2 += uint64(((t1 >> 20) | (t2 << 12)) & 0x03ffffff)
	p.h3 += uint64(((t2 >> 14) | (t3 << 18)) & 0x03ffffff)
	p.h4 += uint64(t3>>8) | hibit

	d0 := p.h0*p.r0 + p.h1*p.s4 + p.h2*p.s3 + p.h3*p.s2 + p.h4*p.s1
	d1 := p.h0*p.r1 + p.h1*p.r0 + p.h2*p.s4 + p.h3*p.s3 + p.h4*p.s2
	d2 := p.h0*p.r2 + p.h1*p.r1 + p.h2*p.r0 + p.h3*p.s4 + p.h4*p.s3
	d3 := p.h0*p.r3 + p.h1*p.r2 + p.h2*p.r1 + p.h3*p.r0 + p.h4*p.s4
	d4 := p.h0*p.r4 + p.h1*p.r3 + p.h2*p.r2 + p.h3*p.r1 + p.h4*p.r0

	c := d0 >> 26
	p.h0 = d0 & 0x03ffffff
	d1 += c
	c = d1 >> 26
	p.h1 = d1 & 0x03ffffff
	d2 += c
	c = d2 >> 26
	p.h2 = d2 & 0x03ffffff
	d3 += c
	c = d3 >> 26
	p.h3 = d3 & 0x03ffffff
	d4 += c
	c = d4 >> 26
	p.h4 = d4 & 0x03ffffff
	p.h0 += c * 5
	c = p.h0 >> 26
	p.h0 &= 0x03ffffff
	p.h1 += c
}

func (p *poly1305State) write(data []byte) {
	if p.bufLen > 0 {
		n := copy(p.buf[p.bufLen:], data)
		p.bufLen += n
		data = data[n:]
		if p.bufLen == 16 {
			p.block(p.buf[:], 1<<24)
			p.bufLen = 0
		}
	}
	for len(data) >= 16 {
		p.block(data[:16], 1<<24)
		data = data[16:]
	}
	if len(data) > 0 {
		p.bufLen = copy(p.buf[:], data)
	}
}

func (p *poly1305State) sum(out *[poly1305TagSize]byte) {
	if p.bufLen > 0 {
		var last [16]byte
		copy(last[:], p.buf[:p.bufLen])
		last[p.bufLen] = 1
		p.block(last[:], 0)
		p.bufLen = 0
	}

	c := p.h1 >> 26
	p.h1 &= 0x03ffffff
	p.h2 += c
	c = p.h2 >> 26
	p.h2 &= 0x03ffffff
	p.h3 += c
	c = p.h3 >> 26
	p.h3 &= 0x03ffffff
	p.h4 += c
	c = p.h4 >> 26
	p.h4 &= 0x03ffffff
	p.h0 += c * 5
	c = p.h0 >> 26
	p.h0 &= 0x03ffffff
	p.h1 += c

	// Compute h + 5 - 2^130 and constant-time select.
	g0 := p.h0 + 5
	c = g0 >> 26
	g0 &= 0x03ffffff
	g1 := p.h1 + c
	c = g1 >> 26
	g1 &= 0x03ffffff
	g2 := p.h2 + c
	c = g2 >> 26
	g2 &= 0x03ffffff
	g3 := p.h3 + c
	c = g3 >> 26
	g3 &= 0x03ffffff
	g4 := p.h4 + c - (1 << 26)

	mask := (g4 >> 63) - 1
	p.h0 = (p.h0 &^ mask) | (g0 & mask)
	p.h1 = (p.h1 &^ mask) | (g1 & mask)
	p.h2 = (p.h2 &^ mask) | (g2 & mask)
	p.h3 = (p.h3 &^ mask) | (g3 & mask)
	p.h4 = (p.h4 &^ mask) | (g4 & mask)

	f0 := (p.h0 | (p.h1 << 26)) & 0xffffffff
	f1 := ((p.h1 >> 6) | (p.h2 << 20)) & 0xffffffff
	f2 := ((p.h2 >> 12) | (p.h3 << 14)) & 0xffffffff
	f3 := ((p.h3 >> 18) | (p.h4 << 8)) & 0xffffffff

	f0 += uint64(p.pad[0])
	f1 += uint64(p.pad[1]) + (f0 >> 32)
	f2 += uint64(p.pad[2]) + (f1 >> 32)
	f3 += uint64(p.pad[3]) + (f2 >> 32)

	binary.LittleEndian.PutUint32(out[0:4], uint32(f0))
	binary.LittleEndian.PutUint32(out[4:8], uint32(f1))
	binary.LittleEndian.PutUint32(out[8:12], uint32(f2))
	binary.LittleEndian.PutUint32(out[12:16], uint32(f3))
}

func poly1305Sum(out *[poly1305TagSize]byte, key *[32]byte, msg []byte) {
	var st poly1305State
	st.init(key)
	st.write(msg)
	st.sum(out)
}

func poly1305AEADTag(out *[poly1305TagSize]byte, key *[32]byte, aad, ciphertext []byte) {
	var st poly1305State
	var zeros [16]byte
	st.init(key)

	st.write(aad)
	if rem := len(aad) % 16; rem != 0 {
		st.write(zeros[:16-rem])
	}

	st.write(ciphertext)
	if rem := len(ciphertext) % 16; rem != 0 {
		st.write(zeros[:16-rem])
	}

	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	st.write(lens[:])
	st.sum(out)
}
