#include <stdint.h>
#include <string.h>

#include "sha256.h"

#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#include <immintrin.h>
static int has_shani(void)
{
	static int cached = -1;
	int val = __atomic_load_n(&cached, __ATOMIC_RELAXED);
	if (val < 0) {
		val = (__builtin_cpu_supports("sha") &&
		       __builtin_cpu_supports("sse4.1") &&
		       __builtin_cpu_supports("ssse3")) ? 1 : 0;
		__atomic_store_n(&cached, val, __ATOMIC_RELAXED);
	}
	return val;
}

__attribute__((target("sha,sse4.1")))
static void processblock_shani(SHA256_CTX *s, const uint8_t *buf)
{
	const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
	__m128i state0 = _mm_loadu_si128((const __m128i *)&s->h[0]);
	__m128i state1 = _mm_loadu_si128((const __m128i *)&s->h[4]);
	__m128i tmp = _mm_shuffle_epi32(state0, 0xB1);
	state1 = _mm_shuffle_epi32(state1, 0x1B);
	state0 = _mm_alignr_epi8(tmp, state1, 8);
	state1 = _mm_blend_epi16(state1, tmp, 0xF0);
	__m128i abef_save = state0, cdgh_save = state1;

	__m128i msg0, msg1, msg2, msg3, msg;
	#define SHANI_R(m, k0, k1, k2, k3) do { \
		msg = _mm_add_epi32(m, _mm_set_epi32(k3, k2, k1, k0)); \
		state1 = _mm_sha256rnds2_epu32(state1, state0, msg); \
		msg = _mm_shuffle_epi32(msg, 0x0E); \
		state0 = _mm_sha256rnds2_epu32(state0, state1, msg); \
	} while (0)
	#define SHANI_M(a, b, c, d) do { \
		a = _mm_sha256msg1_epu32(a, b); \
		__m128i t = _mm_alignr_epi8(d, c, 4); \
		a = _mm_add_epi32(a, t); \
		a = _mm_sha256msg2_epu32(a, d); \
	} while (0)

	msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(buf +  0)), shuf);
	msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(buf + 16)), shuf);
	msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(buf + 32)), shuf);
	msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(buf + 48)), shuf);

	SHANI_R(msg0, 0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u);
	SHANI_R(msg1, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u);
	SHANI_R(msg2, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u);
	SHANI_R(msg3, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u);
	SHANI_M(msg0, msg1, msg2, msg3); SHANI_R(msg0, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu);
	SHANI_M(msg1, msg2, msg3, msg0); SHANI_R(msg1, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau);
	SHANI_M(msg2, msg3, msg0, msg1); SHANI_R(msg2, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u);
	SHANI_M(msg3, msg0, msg1, msg2); SHANI_R(msg3, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u);
	SHANI_M(msg0, msg1, msg2, msg3); SHANI_R(msg0, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u);
	SHANI_M(msg1, msg2, msg3, msg0); SHANI_R(msg1, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u);
	SHANI_M(msg2, msg3, msg0, msg1); SHANI_R(msg2, 0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u);
	SHANI_M(msg3, msg0, msg1, msg2); SHANI_R(msg3, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u);
	SHANI_M(msg0, msg1, msg2, msg3); SHANI_R(msg0, 0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u);
	SHANI_M(msg1, msg2, msg3, msg0); SHANI_R(msg1, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u);
	SHANI_M(msg2, msg3, msg0, msg1); SHANI_R(msg2, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u);
	SHANI_M(msg3, msg0, msg1, msg2); SHANI_R(msg3, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u);
	#undef SHANI_M
	#undef SHANI_R

	state0 = _mm_add_epi32(state0, abef_save);
	state1 = _mm_add_epi32(state1, cdgh_save);
	tmp = _mm_shuffle_epi32(state0, 0x1B);
	state1 = _mm_shuffle_epi32(state1, 0xB1);
	state0 = _mm_blend_epi16(tmp, state1, 0xF0);
	state1 = _mm_alignr_epi8(state1, tmp, 8);
	_mm_storeu_si128((__m128i *)&s->h[0], state0);
	_mm_storeu_si128((__m128i *)&s->h[4], state1);
}
#endif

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
SHA256_Update(SHA256_CTX *ctx, const uint8_t *m, size_t len)
{
	const uint8_t *p = m;
	unsigned r = (unsigned)(ctx->len % 64);
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
	if (has_shani()) {
		ctx->len += len;
		if (r) {
			unsigned fill = 64 - r;
			if (len < fill) {
				memcpy(ctx->buf + r, p, len);
				return;
			}
			memcpy(ctx->buf + r, p, fill);
			processblock_shani(ctx, ctx->buf);
			p += fill;
			len -= fill;
		}
		while (len >= 64) {
			processblock_shani(ctx, p);
			p += 64;
			len -= 64;
		}
		if (len)
			memcpy(ctx->buf, p, len);
		return;
	}
#endif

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
