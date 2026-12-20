/*
 * v2 Alignment-safe ARMv7 NEON I420 (BT.601 limited range) -> RGB565 converter.
 * Fixes all three real-Cortex-A8 hazards found in log-4d79:
 *   1. ZERO [sp] spills inside .Lcol16_loop (saves d8-d15 ONCE in prologue via
 *      unhinted byte-element vst1.8 / restores via vld1.8 in epilogue — safe
 *      with AAPCS 8-byte stack alignment and SCTLR.A=1).
 *   2. 2-row interleaved top/bottom pipeline + zero-vmov {d12,d13}/{d14,d15}
 *      RGB565 packing to hide Cortex-A8 in-order NEON pipe latencies.
 *   3. Optional compile-time flags:
 *        -DUSE_HINTS=1          runtime-guarded :128 (dst) / :64 (Y,U,V) hints
 *                               requiring ((r0|r1|y_stride|dst_stride)&15)==0
 *                               and ((r2|r3|uv_stride)&7)==0, else unhinted!
 *        -DUSE_PLD=1            adds pld prefetching on Y, U, V
 *        -DFN_NAME=<sym>        export symbol name (default neon_i420_rgb565_v2)
 *        -DEXPECTED_LUT_ADDR=x  LUT address guard (default 0x00054560)
 *        -DALLOW_ZERO_DST_STRIDE=1  for L1-row compute-only microbenchmark ONLY
 *                                   (when dst_stride == 0, reuses row 0 buffer!)
 *        -DSTANDALONE_FALLBACK  call extern orig_fallback_fn instead of 0x278c0
 *
 * Exact same BT.601 limited-range integer math as v1 (bias +224/64 = +3.5),
 * so output is BIT-EXACT against v1 on every valid frame!
 */

    .syntax unified
    .arch armv7-a
    .fpu neon
    .arm
    .text
    .align 4

#ifndef FN_NAME
#define FN_NAME neon_i420_rgb565_v2
#endif
#ifndef EXPECTED_LUT_ADDR
#define EXPECTED_LUT_ADDR 0x00054560
#endif
#ifndef USE_HINTS
#define USE_HINTS 0
#endif
#ifndef USE_PLD
#define USE_PLD 0
#endif
#ifndef ALLOW_ZERO_DST_STRIDE
#define ALLOW_ZERO_DST_STRIDE 0
#endif

/* Emit one 16x2 = 32 px column loop body with or without alignment hints & PLD. */
.macro COL16_BODY label, hinted, do_pld
\label:
.if \do_pld
    pld     [r1, #128]
    pld     [r8, #128]
    pld     [r2, #64]
    pld     [r3, #64]
.endif
    /* Load 8 U and 8 V bytes (covers 16x2 = 32 pixels) */
.if \hinted
    vld1.8   {d16}, [r2, :64]!
    vld1.8   {d17}, [r3, :64]!
.else
    vld1.8   {d16}, [r2]!
    vld1.8   {d17}, [r3]!
.endif
    /* Issue left 8-px top & bottom Y loads early to overlap with chroma math! */
.if \hinted
    vld1.8   {d8},  [r1, :64]!
    vld1.8   {d10}, [r8, :64]!
.else
    vld1.8   {d8},  [r1]!
    vld1.8   {d10}, [r8]!
.endif
    vsubl.u8 q9,  d16, d1           /* du[0..7] -> d18, d19 */
    vsubl.u8 q10, d17, d1           /* dv[0..7] -> d20, d21 */
    vqsub.u8 d8,  d8,  d0           /* Y0L - 16 (overlaps with chroma!) */
    vqsub.u8 d10, d10, d0           /* Y1L - 16 */

    vmul.i16 q11, q10, d3[0]        /* rc[0..7] -> d22 (L), d23 (R) */
    vmul.i16 q12, q9,  d5[0]        /* 25*du */
    vmull.u8 q4,  d8,  d2           /* Y0L * 149 */
    vmull.u8 q5,  d10, d2           /* Y1L * 149 */
    vmla.i16 q12, q10, d6[0]        /* gc[0..7] = 25*du + 52*dv -> d24 (L), d25 (R) */
    vmul.i16 q13, q9,  d4[0]        /* bc[0..7] -> d26 (L), d27 (R) */
    vrshr.u16 q4, q4, #1
    vrshr.u16 q5, q5, #1

    /* Duplicate left 4 chroma samples -> q8(rcL), q9(gcL), q10(bcL) */
    vmov     d16, d22
    vmov     d17, d22
    vmov     d18, d24
    vmov     d19, d24
    vmov     d20, d26
    vmov     d21, d26
    vadd.i16 d8,  d8,  d7
    vadd.i16 d9,  d9,  d7
    vadd.i16 d10, d10, d7
    vadd.i16 d11, d11, d7
    vzip.16  d16, d17
    vzip.16  d18, d19
    vzip.16  d20, d21

    /* Interleaved Top & Bottom Left 8 px (ZERO [sp] spills!) */
    vqadd.s16   q14, q4, q8         /* R0_16 */
    vqadd.s16   q15, q5, q8         /* R1_16 */
    vqshrun.s16 d13, q14, #6        /* R0_8 -> d13 (becomes hi0) */
    vqshrun.s16 d15, q15, #6        /* R1_8 -> d15 (becomes hi1) */
    vqsub.s16   q14, q4, q9         /* G0_16 */
    vqsub.s16   q15, q5, q9         /* G1_16 */
    vqshrun.s16 d12, q14, #6        /* G0_8 -> d12 (becomes lo0) */
    vqshrun.s16 d14, q15, #6        /* G1_8 -> d14 (becomes lo1) */
    vqadd.s16   q4,  q4, q10        /* B0_16 */
    vqadd.s16   q5,  q5, q10        /* B1_16 */
    vqshrun.s16 d28, q4, #6         /* B0_8 */
    vqshrun.s16 d30, q5, #6         /* B1_8 */

    /* Pack zero-vmov: {d12=lo0, d13=hi0} and {d14=lo1, d15=hi1} */
    vsri.u8     d13, d12, #5        /* hi0: R0[7:3] | G0[7:5] */
    vsri.u8     d15, d14, #5        /* hi1: R1[7:3] | G1[7:5] */
    vshl.u8     d12, d12, #3
    vshl.u8     d14, d14, #3
    vsri.u8     d12, d28, #3        /* lo0: G0[4:2] | B0[7:3] */
    vsri.u8     d14, d30, #3        /* lo1: G1[4:2] | B1[7:3] */

.if \hinted
    vst2.8      {d12, d13}, [r0, :128]!
    vst2.8      {d14, d15}, [r9, :128]!
.else
    vst2.8      {d12, d13}, [r0]!
    vst2.8      {d14, d15}, [r9]!
.endif

    /* --- Right 8 pixels (top & bottom interleaved, zero [sp] spills!) --- */
.if \hinted
    vld1.8   {d8},  [r1, :64]!
    vld1.8   {d10}, [r8, :64]!
.else
    vld1.8   {d8},  [r1]!
    vld1.8   {d10}, [r8]!
.endif
    vmov     d16, d23
    vmov     d17, d23
    vmov     d18, d25
    vmov     d19, d25
    vmov     d20, d27
    vmov     d21, d27
    vqsub.u8 d8,  d8,  d0
    vqsub.u8 d10, d10, d0
    vzip.16  d16, d17
    vzip.16  d18, d19
    vzip.16  d20, d21
    vmull.u8 q4,  d8,  d2
    vmull.u8 q5,  d10, d2
    vrshr.u16 q4, q4, #1
    vrshr.u16 q5, q5, #1
    vadd.i16 d8,  d8,  d7
    vadd.i16 d9,  d9,  d7
    vadd.i16 d10, d10, d7
    vadd.i16 d11, d11, d7

    vqadd.s16   q14, q4, q8
    vqadd.s16   q15, q5, q8
    vqshrun.s16 d13, q14, #6
    vqshrun.s16 d15, q15, #6
    vqsub.s16   q14, q4, q9
    vqsub.s16   q15, q5, q9
    vqshrun.s16 d12, q14, #6
    vqshrun.s16 d14, q15, #6
    vqadd.s16   q4,  q4, q10
    vqadd.s16   q5,  q5, q10
    vqshrun.s16 d28, q4, #6
    vqshrun.s16 d30, q5, #6

    vsri.u8     d13, d12, #5
    vsri.u8     d15, d14, #5
    vshl.u8     d12, d12, #3
    vshl.u8     d14, d14, #3
    vsri.u8     d12, d28, #3
    vsri.u8     d14, d30, #3

.if \hinted
    vst2.8      {d12, d13}, [r0, :128]!
    vst2.8      {d14, d15}, [r9, :128]!
.else
    vst2.8      {d12, d13}, [r0]!
    vst2.8      {d14, d15}, [r9]!
.endif

    subs    sl, sl, #16
    cmp     sl, #16
    bge     \label
.endm

    .global FN_NAME
#ifdef __ELF__
    .type FN_NAME, %function
#endif
FN_NAME:
    push    {r4, r5, r6, r7, r8, r9, sl, fp, lr}
    ldr     r4, [sp, #36]       /* width */
    ldr     r5, [sp, #40]       /* height */
    ldr     r6, [sp, #44]       /* y_stride */
    ldr     r7, [sp, #48]       /* uv_stride */
    ldr     r8, [sp, #52]       /* dst_stride_bytes */
    ldr     r9, [sp, #56]       /* lut */
    ldr     sl, [sp, #60]       /* mode */

    cmp     sl, #0
    bne     .Lfb
    cmp     r4, #8
    blt     .Lfb
    tst     r4, #7
    bne     .Lfb
    cmp     r5, #2
    blt     .Lfb
    tst     r5, #1
    bne     .Lfb
    cmp     r6, r4
    bne     .Lfb
    cmp     r7, r4, lsr #1
    bne     .Lfb
#if ALLOW_ZERO_DST_STRIDE
    cmp     r8, #0
    beq     .Ldst_ok
#endif
    cmp     r8, r4, lsl #1
    bne     .Lfb
.Ldst_ok:
    tst     r0, #1
    bne     .Lfb
    ldr     sl, =EXPECTED_LUT_ADDR
    cmp     r9, sl
    bne     .Lfb

    /* Save callee-saved d8-d15 ONCE via unhinted byte-element vst1.8 (safe
     * with AAPCS 8-byte stack alignment & SCTLR.A=1!). */
    sub     sp, sp, #64
    mov     ip, sp
    vst1.8  {d8, d9, d10, d11}, [ip]!
    vst1.8  {d12, d13, d14, d15}, [ip]!

#if ALLOW_ZERO_DST_STRIDE
    /* Save original dst base in fp only if dst_stride == 0 (never used in prod) */
    mov     fp, r0
#endif
    mov     r7, r8              /* dst_stride_bytes */

    /* Load NEON constants into d0-d7 */
    vmov.u8  d0, #16
    vmov.u8  d1, #128
    vmov.u8  d2, #149
    vmov.i16 d3, #102
    vmov.i16 d4, #126
    vmov.i16 d5, #25
    vmov.i16 d6, #52
    vmov.i16 d7, #224           /* +0.5 round +3.0 mean Bayer dither (matches v1!) */

#if USE_HINTS
    /* Runtime alignment-hint guard:
     *   :128 on dst/Y requires ((r0 | r1 | y_stride | dst_stride) & 15) == 0
     *   :64  on U/V   requires ((r2 | r3 | uv_stride) & 7) == 0
     *   where uv_stride == r4 >> 1. */
    orr     ip, r0, r1
    orr     ip, ip, r6
    orr     ip, ip, r7
    tst     ip, #15
    bne     .Lrow_unhinted
    orr     ip, r2, r3
    orr     ip, ip, r4, lsr #1
    tst     ip, #7
    bne     .Lrow_unhinted

.Lrow_hinted:
#if ALLOW_ZERO_DST_STRIDE
    cmp     r7, #0
    moveq   r0, fp
#endif
    add     r8, r1, r6
    add     r9, r0, r7
    mov     sl, r4
    cmp     sl, #16
    blt     .Ltail_8
    COL16_BODY .Lcol16_hinted, 1, USE_PLD
    cmp     sl, #0
    beq     .Lrow_hinted_done
    b       .Ltail_8_from_hinted

.Lrow_hinted_done:
    add     r0, r0, r7
    add     r1, r1, r6
    subs    r5, r5, #2
    bgt     .Lrow_hinted
    b       .Ldone
#endif /* USE_HINTS */

.Lrow_unhinted:
#if ALLOW_ZERO_DST_STRIDE
    cmp     r7, #0
    moveq   r0, fp
#endif
    add     r8, r1, r6
    add     r9, r0, r7
    mov     sl, r4
    cmp     sl, #16
    blt     .Ltail_8
    COL16_BODY .Lcol16_unhinted, 0, USE_PLD
    cmp     sl, #0
    beq     .Lrow_unhinted_done

.Ltail_8:
    /* Safely read exactly 4 U + 4 V bytes (never overread past plane!).
     * Uses lr/ip instead of fp so fp stays intact for ALLOW_ZERO_DST_STRIDE. */
    ldrb    lr, [r2], #1
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #8
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #16
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #24
    vmov    d16[0], lr
    ldrb    lr, [r3], #1
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #8
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #16
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #24
    vmov    d17[0], lr

    vld1.8   {d8},  [r1]!
    vld1.8   {d10}, [r8]!
    vsubl.u8 q9,  d16, d1
    vsubl.u8 q10, d17, d1
    vqsub.u8 d8,  d8,  d0
    vqsub.u8 d10, d10, d0
    vmul.i16 q11, q10, d3[0]
    vmul.i16 q12, q9,  d5[0]
    vmull.u8 q4,  d8,  d2
    vmull.u8 q5,  d10, d2
    vmla.i16 q12, q10, d6[0]
    vmul.i16 q13, q9,  d4[0]
    vrshr.u16 q4, q4, #1
    vrshr.u16 q5, q5, #1
    vmov     d16, d22
    vmov     d17, d22
    vmov     d18, d24
    vmov     d19, d24
    vmov     d20, d26
    vmov     d21, d26
    vadd.i16 d8,  d8,  d7
    vadd.i16 d9,  d9,  d7
    vadd.i16 d10, d10, d7
    vadd.i16 d11, d11, d7
    vzip.16  d16, d17
    vzip.16  d18, d19
    vzip.16  d20, d21
    vqadd.s16   q14, q4, q8
    vqadd.s16   q15, q5, q8
    vqshrun.s16 d13, q14, #6
    vqshrun.s16 d15, q15, #6
    vqsub.s16   q14, q4, q9
    vqsub.s16   q15, q5, q9
    vqshrun.s16 d12, q14, #6
    vqshrun.s16 d14, q15, #6
    vqadd.s16   q4,  q4, q10
    vqadd.s16   q5,  q5, q10
    vqshrun.s16 d28, q4, #6
    vqshrun.s16 d30, q5, #6
    vsri.u8     d13, d12, #5
    vsri.u8     d15, d14, #5
    vshl.u8     d12, d12, #3
    vshl.u8     d14, d14, #3
    vsri.u8     d12, d28, #3
    vsri.u8     d14, d30, #3
    vst2.8      {d12, d13}, [r0]!
    vst2.8      {d14, d15}, [r9]!

.Lrow_unhinted_done:
    add     r0, r0, r7
    add     r1, r1, r6
    subs    r5, r5, #2
    bgt     .Lrow_unhinted
    b       .Ldone

#if USE_HINTS
.Ltail_8_from_hinted:
    /* Same tail for hinted row loop (returns to .Lrow_hinted_done!) */
    ldrb    lr, [r2], #1
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #8
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #16
    ldrb    ip, [r2], #1
    orr     lr, lr, ip, lsl #24
    vmov    d16[0], lr
    ldrb    lr, [r3], #1
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #8
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #16
    ldrb    ip, [r3], #1
    orr     lr, lr, ip, lsl #24
    vmov    d17[0], lr

    vld1.8   {d8},  [r1]!
    vld1.8   {d10}, [r8]!
    vsubl.u8 q9,  d16, d1
    vsubl.u8 q10, d17, d1
    vqsub.u8 d8,  d8,  d0
    vqsub.u8 d10, d10, d0
    vmul.i16 q11, q10, d3[0]
    vmul.i16 q12, q9,  d5[0]
    vmull.u8 q4,  d8,  d2
    vmull.u8 q5,  d10, d2
    vmla.i16 q12, q10, d6[0]
    vmul.i16 q13, q9,  d4[0]
    vrshr.u16 q4, q4, #1
    vrshr.u16 q5, q5, #1
    vmov     d16, d22
    vmov     d17, d22
    vmov     d18, d24
    vmov     d19, d24
    vmov     d20, d26
    vmov     d21, d26
    vadd.i16 d8,  d8,  d7
    vadd.i16 d9,  d9,  d7
    vadd.i16 d10, d10, d7
    vadd.i16 d11, d11, d7
    vzip.16  d16, d17
    vzip.16  d18, d19
    vzip.16  d20, d21
    vqadd.s16   q14, q4, q8
    vqadd.s16   q15, q5, q8
    vqshrun.s16 d13, q14, #6
    vqshrun.s16 d15, q15, #6
    vqsub.s16   q14, q4, q9
    vqsub.s16   q15, q5, q9
    vqshrun.s16 d12, q14, #6
    vqshrun.s16 d14, q15, #6
    vqadd.s16   q4,  q4, q10
    vqadd.s16   q5,  q5, q10
    vqshrun.s16 d28, q4, #6
    vqshrun.s16 d30, q5, #6
    vsri.u8     d13, d12, #5
    vsri.u8     d15, d14, #5
    vshl.u8     d12, d12, #3
    vshl.u8     d14, d14, #3
    vsri.u8     d12, d28, #3
    vsri.u8     d14, d30, #3
    vst2.8      {d12, d13}, [r0]!
    vst2.8      {d14, d15}, [r9]!
    b       .Lrow_hinted_done
#endif

.Ldone:
    /* Restore callee-saved d8-d15 via unhinted byte-element vld1.8 */
    mov     ip, sp
    vld1.8  {d8, d9, d10, d11}, [ip]!
    vld1.8  {d12, d13, d14, d15}, [ip]!
    add     sp, sp, #64
    pop     {r4, r5, r6, r7, r8, r9, sl, fp, pc}

.Lfb:
    pop     {r4, r5, r6, r7, r8, r9, sl, fp, lr}
#ifdef STANDALONE_FALLBACK
    b       orig_fallback_fn
#else
    ldr     pc, [pc, #-4]
    .word   0x000278c0
#endif
#ifdef __ELF__
    .size FN_NAME, .-FN_NAME
#endif
