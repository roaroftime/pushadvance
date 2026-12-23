extern char g_7ff71d86cf20;

int VM_1()
{
    unsigned int v0;  // [bp-0x18]
    unsigned int v1;  // [bp-0x14]

    v1 = 0;
    for (v0 = 0; v0 < 5; v0 += 1)
    {
        v1 += 1;
    }
    printf(&g_7ff71d86cf20, v1);
    return 0;
}
