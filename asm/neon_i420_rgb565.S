/*
 * Alignment-safe ARMv7 NEON I420 (YUV420P BT.601 limited range) -> RGB565 converter
 * Drop-in replacement for AutoKit.exe (2022.02.15-5897) function 0x000278c0.
 *
 * Signature (AAPCS / WinCE ARM):
 *   void neon_i420_rgb565(
 *       uint16_t *dst,        // r0
 *       const uint8_t *y,     // r1
 *       const uint8_t *u,     // r2
 *       const uint8_t *v,     // r3
 *       int width,            // [sp+0]
 *       int height,           // [sp+4]
 *       int y_stride,         // [sp+8]
 *       int uv_stride,        // [sp+12]
 *       int dst_stride_bytes, // [sp+16]
 *       const uint32_t *lut,  // [sp+20]
 *       int mode              // [sp+24]
 *   );
 *
 * Safety guarantees:
 *   - Uses ONLY caller-saved NEON registers (d0-d7, d16-d31). Zero vpush {d8-d15},
 *     so no custom WinCE .pdata unwind record is required for VFP/NEON state.
 *   - Strictly SCTLR.A=1 alignment-safe: every vector load is vld1.8 (byte element),
 *     every vector store is vst2.8 (byte element), zero :64/:128 hints.
 *   - Never overreads past the end of U/V planes (8-pixel tail uses 4x ldrb).
 *   - Guarded fast path: if any precondition fails, jumps straight to the untouched
 *     original 0x000278c0 with r0-r3 and stack args intact.
 *
 * Color matrix (matched to AutoKit.exe 0x00054560 LUT, BT.601 limited range):
 *   Y' = vrshr.u16((max(Y - 16, 0) * 149), 1)   // ~74.5 * (Y-16) = 1.16406 * 64
 *   R  = vqshrun.s16(vqadd.s16(Y' + 32,  102 * (V-128)), 6)
 *   G  = vqshrun.s16(vqadd.s16(Y' + 32,  -25 * (U-128) - 52 * (V-128)), 6)
 *   B  = vqshrun.s16(vqadd.s16(Y' + 32,  126 * (U-128)), 6)
 *
 * Build flags when testing standalone:
 *   define STANDALONE_FALLBACK to call external fallback_fn symbol instead of 0x000278c0.
 *   define EXPECTED_LUT_ADDR (default 0x00054560) for testing with relocated LUT copy.
 */

    .syntax unified
    .arch armv7-a
    .fpu neon
    .arm
    .text
    .align 4

#ifndef EXPECTED_LUT_ADDR
#define EXPECTED_LUT_ADDR 0x00054560
#endif

    .global neon_i420_rgb565
#ifdef __ELF__
    .type neon_i420_rgb565, %function
#endif
neon_i420_rgb565:
    /* Preserve only callee-saved integer regs we touch; r0-r3 & stack stay intact
     * until all fast-path guards pass. */
    push    {r4, r5, r6, r7, r8, r9, sl, fp, lr}
    /* Saved 9 regs = 36 bytes -> caller args sit at [sp + 36 .. sp + 60]:
     *   [sp+36] width
     *   [sp+40] height
     *   [sp+44] y_stride
     *   [sp+48] uv_stride
     *   [sp+52] dst_stride_bytes
     *   [sp+56] lut
     *   [sp+60] mode
     */
    ldr     r4, [sp, #36]       /* width */
    ldr     r5, [sp, #40]       /* height */
    ldr     r6, [sp, #44]       /* y_stride */
    ldr     r7, [sp, #48]       /* uv_stride */
    ldr     r8, [sp, #52]       /* dst_stride_bytes */
    ldr     r9, [sp, #56]       /* lut */
    ldr     sl, [sp, #60]       /* mode */

    /* Guard 1: mode == 0 */
    cmp     sl, #0
    bne     .Lfallback

    /* Guard 2: width >= 8 && (width & 7) == 0 */
    cmp     r4, #8
    blt     .Lfallback
    tst     r4, #7
    bne     .Lfallback

    /* Guard 3: height >= 2 && (height & 1) == 0 */
    cmp     r5, #2
    blt     .Lfallback
    tst     r5, #1
    bne     .Lfallback

    /* Guard 4: y_stride == width */
    cmp     r6, r4
    bne     .Lfallback

    /* Guard 5: uv_stride == (width >> 1) */
    cmp     r7, r4, lsr #1
    bne     .Lfallback

    /* Guard 6: dst_stride_bytes == (width << 1) */
    cmp     r8, r4, lsl #1
    bne     .Lfallback

    /* Guard 7: ((uintptr_t)dst & 1) == 0 */
    tst     r0, #1
    bne     .Lfallback

    /* Guard 8: lut == EXPECTED_LUT_ADDR */
    ldr     sl, =EXPECTED_LUT_ADDR
    cmp     r9, sl
    bne     .Lfallback

    /* ---- Fast path guaranteed ---- */
    /* r0 = dst0, r1 = y0, r2 = u, r3 = v
     * r4 = width (multiple of 8, >= 8)
     * r5 = height (even, >= 2)
     * r6 = y_stride (== width)
     * r7 = dst_stride (== width * 2)  [reuse r7 = r8]
     * r8 = y1 = y0 + width
     * r9 = dst1 = dst0 + dst_stride
     * sl = col counter
     * fp = temp / tail bytes
     * ip = temp
     * lr = temp
     */
    mov     r7, r8              /* dst_stride_bytes */
    sub     sp, sp, #8          /* 8-byte scratch slot for R8 (vst1.8/vld1.8, always safe) */

    /* Load NEON constants into caller-saved d0-d7 */
    vmov.u8  d0, #16            /* Y black level */
    vmov.u8  d1, #128           /* U/V neutral */
    vmov.u8  d2, #149           /* Y coeff * 2 (then vrshr.u16 #1 -> 74.5) */
    vmov.i16 d3, #102           /* V -> R */
    vmov.i16 d4, #126           /* U -> B */
    vmov.i16 d5, #25            /* -(U -> G), subtracted via vqsub.s16 */
    vmov.i16 d6, #52            /* -(V -> G), subtracted via vqsub.s16 */
    vmov.i16 d7, #224           /* +3.5: +0.5 round +3.0 mean of orig 2x2 Bayer (+0,+2,+4,+6) */

.Lrow_loop:
    add     r8, r1, r6          /* y1 = y0 + y_stride */
    add     r9, r0, r7          /* dst1 = dst0 + dst_stride */
    mov     sl, r4              /* cols remaining */

    cmp     sl, #16
    blt     .Ltail_8

.Lcol16_loop:
    /* Load 8 U and 8 V bytes (covers 16x2 = 32 pixels) */
    vld1.8   {d16}, [r2]!
    vld1.8   {d17}, [r3]!

    /* du = u - 128, dv = v - 128 (signed int16) */
    vsubl.u8 q9,  d16, d1       /* du[0..7] -> d18, d19 */
    vsubl.u8 q10, d17, d1       /* dv[0..7] -> d20, d21 */

    /* Compute chroma contributions ONCE for both rows (8 chroma samples):
     *   rc = 102 * dv        -> d22 (left 4), d23 (right 4)
     *   gc = -25*du - 52*dv  -> d24 (left 4), d25 (right 4)
     *   bc = 126 * du        -> d26 (left 4), d27 (right 4) */
    vmul.s16 q11, q10, d3[0]
    vmul.s16 q12, q9,  d5[0]
    vmla.s16 q12, q10, d6[0]
    vmul.s16 q13, q9,  d4[0]

    /* --- Left 8 pixels (top row + bottom row) --- */
    vmov     d16, d22
    vmov     d17, d22
    vzip.16  d16, d17           /* q8  = rc[0,0,1,1,2,2,3,3] */
    vmov     d18, d24
    vmov     d19, d24
    vzip.16  d18, d19           /* q9  = gc[0,0,1,1,2,2,3,3] */
    vmov     d20, d26
    vmov     d21, d26
    vzip.16  d20, d21           /* q10 = bc[0,0,1,1,2,2,3,3] */

    /* Top row left 8 px: r1 -> r0 */
    vld1.8      {d28}, [r1]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6    /* R8 */
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6    /* G8 */
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6    /* B8 */
    vld1.8      {d30}, [sp]     /* R8 */
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3    /* lo: G4:G2 | B7:B3 */
    vsri.u8     d30, d31, #5    /* hi: R7:R3 | G7:G5 */
    vst2.8      {d29, d30}, [r0]!

    /* Bottom row left 8 px: r8 -> r9 */
    vld1.8      {d28}, [r8]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6
    vld1.8      {d30}, [sp]
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3
    vsri.u8     d30, d31, #5
    vst2.8      {d29, d30}, [r9]!

    /* --- Right 8 pixels (top row + bottom row) --- */
    vmov     d16, d23
    vmov     d17, d23
    vzip.16  d16, d17           /* q8  = rc[4,4,5,5,6,6,7,7] */
    vmov     d18, d25
    vmov     d19, d25
    vzip.16  d18, d19           /* q9  = gc[4,4,5,5,6,6,7,7] */
    vmov     d20, d27
    vmov     d21, d27
    vzip.16  d20, d21           /* q10 = bc[4,4,5,5,6,6,7,7] */

    /* Top row right 8 px: r1 -> r0 */
    vld1.8      {d28}, [r1]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6
    vld1.8      {d30}, [sp]
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3
    vsri.u8     d30, d31, #5
    vst2.8      {d29, d30}, [r0]!

    /* Bottom row right 8 px: r8 -> r9 */
    vld1.8      {d28}, [r8]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6
    vld1.8      {d30}, [sp]
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3
    vsri.u8     d30, d31, #5
    vst2.8      {d29, d30}, [r9]!

    subs    sl, sl, #16
    cmp     sl, #16
    bge     .Lcol16_loop

    cmp     sl, #0
    beq     .Lrow_done

.Ltail_8:
    /* Safely read exactly 4 U bytes and 4 V bytes (never overread past plane!) */
    ldrb    fp, [r2], #1
    ldrb    ip, [r2], #1
    orr     fp, fp, ip, lsl #8
    ldrb    ip, [r2], #1
    orr     fp, fp, ip, lsl #16
    ldrb    ip, [r2], #1
    orr     fp, fp, ip, lsl #24
    vmov    d16[0], fp

    ldrb    fp, [r3], #1
    ldrb    ip, [r3], #1
    orr     fp, fp, ip, lsl #8
    ldrb    ip, [r3], #1
    orr     fp, fp, ip, lsl #16
    ldrb    ip, [r3], #1
    orr     fp, fp, ip, lsl #24
    vmov    d17[0], fp

    vsubl.u8 q9,  d16, d1
    vsubl.u8 q10, d17, d1
    vmul.s16 q11, q10, d3[0]
    vmul.s16 q12, q9,  d5[0]
    vmla.s16 q12, q10, d6[0]
    vmul.s16 q13, q9,  d4[0]

    vmov     d16, d22
    vmov     d17, d22
    vzip.16  d16, d17
    vmov     d18, d24
    vmov     d19, d24
    vzip.16  d18, d19
    vmov     d20, d26
    vmov     d21, d26
    vzip.16  d20, d21

    /* Top row tail 8 px */
    vld1.8      {d28}, [r1]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6
    vld1.8      {d30}, [sp]
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3
    vsri.u8     d30, d31, #5
    vst2.8      {d29, d30}, [r0]!

    /* Bottom row tail 8 px */
    vld1.8      {d28}, [r8]!
    vqsub.u8    d28, d28, d0
    vmull.u8    q14, d28, d2
    vrshr.u16   q14, q14, #1
    vadd.s16    d28, d28, d7
    vadd.s16    d29, d29, d7
    vqadd.s16   q15, q14, q8
    vqshrun.s16 d30, q15, #6
    vst1.8      {d30}, [sp]
    vqsub.s16   q15, q14, q9    /* G = Y' + 32 - (25*du + 52*dv) */
    vqshrun.s16 d31, q15, #6
    vqadd.s16   q14, q14, q10
    vqshrun.s16 d28, q14, #6
    vld1.8      {d30}, [sp]
    vshl.u8     d29, d31, #3
    vsri.u8     d29, d28, #3
    vsri.u8     d30, d31, #5
    vst2.8      {d29, d30}, [r9]!

.Lrow_done:
    add     r0, r0, r7          /* skip bottom row -> next pair row 0 */
    add     r1, r1, r6          /* skip bottom Y row -> next pair Y row 0 */
    /* r2, r3 already point to next UV row */
    subs    r5, r5, #2
    bgt     .Lrow_loop

    add     sp, sp, #8
    pop     {r4, r5, r6, r7, r8, r9, sl, fp, pc}

.Lfallback:
    pop     {r4, r5, r6, r7, r8, r9, sl, fp, lr}
#ifdef STANDALONE_FALLBACK
    b       orig_fallback_fn
#else
    ldr     pc, [pc, #-4]
    .word   0x000278c0
#endif
#ifdef __ELF__
    .size neon_i420_rgb565, .-neon_i420_rgb565
#endif
