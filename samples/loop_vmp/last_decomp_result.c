extern char g_14001ad08;

int VM_1()
{
    unsigned int v2;  // [bp-0x114]
    unsigned int v3;  // [bp-0xf4]

    Nop();
    v2 = 0;
    for (v3 = 0; v3 < 5; v3 += 1)
    {
        v2 += 1;
    }
    printf(&g_14001ad08, v2);
    return 0;
}
