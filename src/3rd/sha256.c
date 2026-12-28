#include <stdint.h>
#include <string.h>

#include "sha256.h"

static inline uint32_t ror32(uint32_t n, unsigned k) { return (n >> k) | (n << (32u - k)); }
#define Ch(x,y,z)  ((z) ^ ((x) & ((y) ^ (z))))
#define Maj(x,y,z) (((x) & (y)) | ((z) & ((x) | (y))))
#define S0(x)      (ror32(x,2) ^ ror32(x,13) ^ ror32(x,22))
#define S1(x)      (ror32(x,6) ^ ror32(x,11) ^ ror32(x,25))
#define R0(x)      (ror32(x,7) ^ ror32(x,18) ^ ((x)>>3))
#define R1(x)      (ror32(x,17) ^ ror32(x,19) ^ ((x)>>10))

#define ROUND_LOAD(a,b,c,d,e,f,g,h,k,w) do { \
	uint32_t t1 = (h) + S1(e) + Ch(e,f,g) + (k) + (w); \
	uint32_t t2 = S0(a) + Maj(a,b,c); \
	(d) += t1; \
	(h) = t1 + t2; \
} while (0)

#define SCHED(i) \
	(W[(i)&15] += R1(W[((i)-2)&15]) + W[((i)-7)&15] + R0(W[((i)-15)&15]))

#define ROUND_EXP(a,b,c,d,e,f,g,h,k,i) \
	ROUND_LOAD(a,b,c,d,e,f,g,h,k,SCHED(i))

static void
processblock(SHA256_CTX *s, const uint8_t *buf)
{
	uint32_t W[16];
	for (int i = 0; i < 16; i++) {
		uint32_t v;
		memcpy(&v, buf + 4 * i, 4);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
		W[i] = __builtin_bswap32(v);
#else
		W[i] = v;
#endif
	}

	uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
	uint32_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];

	ROUND_LOAD(a,b,c,d,e,f,g,h,0x428a2f98u,W[0]);
	ROUND_LOAD(h,a,b,c,d,e,f,g,0x71374491u,W[1]);
	ROUND_LOAD(g,h,a,b,c,d,e,f,0xb5c0fbcfu,W[2]);
	ROUND_LOAD(f,g,h,a,b,c,d,e,0xe9b5dba5u,W[3]);
	ROUND_LOAD(e,f,g,h,a,b,c,d,0x3956c25bu,W[4]);
	ROUND_LOAD(d,e,f,g,h,a,b,c,0x59f111f1u,W[5]);
	ROUND_LOAD(c,d,e,f,g,h,a,b,0x923f82a4u,W[6]);
	ROUND_LOAD(b,c,d,e,f,g,h,a,0xab1c5ed5u,W[7]);
	ROUND_LOAD(a,b,c,d,e,f,g,h,0xd807aa98u,W[8]);
	ROUND_LOAD(h,a,b,c,d,e,f,g,0x12835b01u,W[9]);
	ROUND_LOAD(g,h,a,b,c,d,e,f,0x243185beu,W[10]);
	ROUND_LOAD(f,g,h,a,b,c,d,e,0x550c7dc3u,W[11]);
	ROUND_LOAD(e,f,g,h,a,b,c,d,0x72be5d74u,W[12]);
	ROUND_LOAD(d,e,f,g,h,a,b,c,0x80deb1feu,W[13]);
	ROUND_LOAD(c,d,e,f,g,h,a,b,0x9bdc06a7u,W[14]);
	ROUND_LOAD(b,c,d,e,f,g,h,a,0xc19bf174u,W[15]);

	ROUND_EXP(a,b,c,d,e,f,g,h,0xe49b69c1u,16);
	ROUND_EXP(h,a,b,c,d,e,f,g,0xefbe4786u,17);
	ROUND_EXP(g,h,a,b,c,d,e,f,0x0fc19dc6u,18);
	ROUND_EXP(f,g,h,a,b,c,d,e,0x240ca1ccu,19);
	ROUND_EXP(e,f,g,h,a,b,c,d,0x2de92c6fu,20);
	ROUND_EXP(d,e,f,g,h,a,b,c,0x4a7484aau,21);
	ROUND_EXP(c,d,e,f,g,h,a,b,0x5cb0a9dcu,22);
	ROUND_EXP(b,c,d,e,f,g,h,a,0x76f988dau,23);
	ROUND_EXP(a,b,c,d,e,f,g,h,0x983e5152u,24);
	ROUND_EXP(h,a,b,c,d,e,f,g,0xa831c66du,25);
	ROUND_EXP(g,h,a,b,c,d,e,f,0xb00327c8u,26);
	ROUND_EXP(f,g,h,a,b,c,d,e,0xbf597fc7u,27);
	ROUND_EXP(e,f,g,h,a,b,c,d,0xc6e00bf3u,28);
	ROUND_EXP(d,e,f,g,h,a,b,c,0xd5a79147u,29);
	ROUND_EXP(c,d,e,f,g,h,a,b,0x06ca6351u,30);
	ROUND_EXP(b,c,d,e,f,g,h,a,0x14292967u,31);

	ROUND_EXP(a,b,c,d,e,f,g,h,0x27b70a85u,32);
	ROUND_EXP(h,a,b,c,d,e,f,g,0x2e1b2138u,33);
	ROUND_EXP(g,h,a,b,c,d,e,f,0x4d2c6dfcu,34);
	ROUND_EXP(f,g,h,a,b,c,d,e,0x53380d13u,35);
	ROUND_EXP(e,f,g,h,a,b,c,d,0x650a7354u,36);
	ROUND_EXP(d,e,f,g,h,a,b,c,0x766a0abbu,37);
	ROUND_EXP(c,d,e,f,g,h,a,b,0x81c2c92eu,38);
	ROUND_EXP(b,c,d,e,f,g,h,a,0x92722c85u,39);
	ROUND_EXP(a,b,c,d,e,f,g,h,0xa2bfe8a1u,40);
	ROUND_EXP(h,a,b,c,d,e,f,g,0xa81a664bu,41);
	ROUND_EXP(g,h,a,b,c,d,e,f,0xc24b8b70u,42);
	ROUND_EXP(f,g,h,a,b,c,d,e,0xc76c51a3u,43);
	ROUND_EXP(e,f,g,h,a,b,c,d,0xd192e819u,44);
	ROUND_EXP(d,e,f,g,h,a,b,c,0xd6990624u,45);
	ROUND_EXP(c,d,e,f,g,h,a,b,0xf40e3585u,46);
	ROUND_EXP(b,c,d,e,f,g,h,a,0x106aa070u,47);

	ROUND_EXP(a,b,c,d,e,f,g,h,0x19a4c116u,48);
	ROUND_EXP(h,a,b,c,d,e,f,g,0x1e376c08u,49);
	ROUND_EXP(g,h,a,b,c,d,e,f,0x2748774cu,50);
	ROUND_EXP(f,g,h,a,b,c,d,e,0x34b0bcb5u,51);
	ROUND_EXP(e,f,g,h,a,b,c,d,0x391c0cb3u,52);
	ROUND_EXP(d,e,f,g,h,a,b,c,0x4ed8aa4au,53);
	ROUND_EXP(c,d,e,f,g,h,a,b,0x5b9cca4fu,54);
	ROUND_EXP(b,c,d,e,f,g,h,a,0x682e6ff3u,55);
	ROUND_EXP(a,b,c,d,e,f,g,h,0x748f82eeu,56);
	ROUND_EXP(h,a,b,c,d,e,f,g,0x78a5636fu,57);
	ROUND_EXP(g,h,a,b,c,d,e,f,0x84c87814u,58);
	ROUND_EXP(f,g,h,a,b,c,d,e,0x8cc70208u,59);
	ROUND_EXP(e,f,g,h,a,b,c,d,0x90befffau,60);
	ROUND_EXP(d,e,f,g,h,a,b,c,0xa4506cebu,61);
	ROUND_EXP(c,d,e,f,g,h,a,b,0xbef9a3f7u,62);
	ROUND_EXP(b,c,d,e,f,g,h,a,0xc67178f2u,63);

	s->h[0] += a;
	s->h[1] += b;
	s->h[2] += c;
	s->h[3] += d;
	s->h[4] += e;
	s->h[5] += f;
	s->h[6] += g;
	s->h[7] += h;
}

static void
pad(SHA256_CTX *s)
{
	unsigned r = (unsigned)(s->len % 64);

	s->buf[r++] = 0x80;
	if (r > 56) {
		memset(s->buf + r, 0, 64 - r);
		r = 0;
		processblock(s, s->buf);
	}
	memset(s->buf + r, 0, 56 - r);
	uint64_t bits = s->len * 8;
	s->buf[56] = (uint8_t)(bits >> 56);
	s->buf[57] = (uint8_t)(bits >> 48);
	s->buf[58] = (uint8_t)(bits >> 40);
	s->buf[59] = (uint8_t)(bits >> 32);
	s->buf[60] = (uint8_t)(bits >> 24);
	s->buf[61] = (uint8_t)(bits >> 16);
	s->buf[62] = (uint8_t)(bits >> 8);
	s->buf[63] = (uint8_t)bits;
	processblock(s, s->buf);
}

void
SHA256_Init(SHA256_CTX *ctx)
{
	ctx->len = 0;
	ctx->h[0] = 0x6a09e667u;
	ctx->h[1] = 0xbb67ae85u;
	ctx->h[2] = 0x3c6ef372u;
	ctx->h[3] = 0xa54ff53au;
	ctx->h[4] = 0x510e527fu;
	ctx->h[5] = 0x9b05688cu;
	ctx->h[6] = 0x1f83d9abu;
	ctx->h[7] = 0x5be0cd19u;
}

void
SHA256_Sum_n(SHA256_CTX *ctx, uint8_t *md, int n)
{
	pad(ctx);
	for (int i = 0; i < n; i++) {
		md[4*i]   = (uint8_t)(ctx->h[i] >> 24);
		md[4*i+1] = (uint8_t)(ctx->h[i] >> 16);
		md[4*i+2] = (uint8_t)(ctx->h[i] >> 8);
		md[4*i+3] = (uint8_t)ctx->h[i];
	}
}

void
SHA256_Update(SHA256_CTX *ctx, const uint8_t *m, unsigned long len)
{
	const uint8_t *p = m;
	unsigned r = (unsigned)(ctx->len % 64);

	ctx->len += len;
	if (r) {
		unsigned fill = 64 - r;
		if (len < fill) {
			memcpy(ctx->buf + r, p, len);
			return;
		}
		memcpy(ctx->buf + r, p, fill);
		processblock(ctx, ctx->buf);
		p += fill;
		len -= fill;
	}
	while (len >= 64) {
		processblock(ctx, p);
		p += 64;
		len -= 64;
	}
	if (len)
		memcpy(ctx->buf, p, len);
}

void
SHA256_Final(SHA256_CTX *ctx, uint8_t *md)
{
	SHA256_Sum_n(ctx, md, 8);
}
