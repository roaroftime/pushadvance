extern char g_14009c000;  // "%d"
extern char g_14009c008;  // "Correct"
extern char g_14009c010;  // "Wrong"

int VM_1()
{
    unsigned long v0;  // [bp-0x18]

    *((int *)&v0) = [D] amd64g_calculate_rflags_all(0x14<64>, (BitwiseNeg stack_base+0), 0x0<64>, 0x0<64>);
    scanf(&g_14009c000, &v0);
    if ((int)v0 != 5)
        printf(&g_14009c010);
    else
        printf(&g_14009c008);
    return 0;
}
