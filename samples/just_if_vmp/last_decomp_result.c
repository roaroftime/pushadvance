extern char g_14009c000;
extern char g_14009c008;
extern char g_14009c010;
extern char g_1400a0000;
extern char g_1400a0aaf;
extern char g_1401221ed;
extern char g_140170d95;

int VM_1()
{
    unsigned long v0;  // [bp-0x18]

    *((int *)&v0) = [D] amd64g_calculate_rflags_all(0x14<64>, (BitwiseNeg stack_base+0), 0x0<64>, 0x0<64>);
    scanf(&g_14009c000, (unsigned int)&v0);
    if (5370219925 + (~((*((int *)(-1 + !(!(int)v0 - 5) & &g_1400a0000 | ~(-1 + !(!(int)v0 - 5)) & &g_1400a0aaf)) ^ (unsigned int)(-1 + !(!(int)v0 - 5) & &g_1400a0000 | ~(-1 + !(!(int)v0 - 5)) & &g_1400a0aaf)) + 404782436 ^ 2048752930) ^ 1348431271) == 5369897453)
        printf(&g_14009c010);
    else
        printf(&g_14009c008);
    return 0;
}
