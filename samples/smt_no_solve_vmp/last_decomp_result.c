extern char g_7ff73d609310;
extern char g_7ff73d609324;
extern char g_7ff73d609338;
extern char g_7ff73d609344;

int VM_1()
{
    unsigned long long v0;  // [bp-0x60]
    void* v3;  // [bp-0x28]
    char v4;  // [bp-0x20], Other Possible Types: unsigned long
    unsigned long v5;  // [bp-0x18]

    v3 = 0;
    printf(&g_7ff73d609310);
    scanf(&g_7ff73d609324, (unsigned int)&v4);
    for (; v4; v4 = (0 CONCAT v4) /m 10)
    {
        v5 = v3 * 32 + v3;
        v3 = v5 + (long long)((0 CONCAT v4) /m 10 >> 64);
        v0 = v3 >> 3;
        v3 ^= v0;
    }
    if (v3 != 226292709949525)
        printf(&g_7ff73d609344);
    else
        printf(&g_7ff73d609338);
    return 0;
}
