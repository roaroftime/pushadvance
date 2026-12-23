extern char g_7ff73d609310;
extern char g_7ff73d609324;
extern char g_7ff73d609338;
extern char g_7ff73d609344;

int VM_1()
{
    void* v3;  // [bp-0x28], Other Possible Types: unsigned long
    unsigned long v4;  // [bp-0x20], Other Possible Types: char
    unsigned long v5;  // [bp-0x18]

    v3 = 0;
    printf(&g_7ff73d609310);
    scanf(&g_7ff73d609324, (unsigned int)&v4);
    for (; *((long long *)&v4); v4 = *((long long *)&v4) / 10)
    {
        v5 = v3 * 32 + v3;
        v3 = v5 + *((long long *)&v4) % 10;
        v3 ^= v3 >> 3;
    }
    if (v3 != 226292709949525)
        printf(&g_7ff73d609344);
    else
        printf(&g_7ff73d609338);
    return 0;
}
