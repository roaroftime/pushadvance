extern char g_7ff71d86cf20;
extern char g_7ff71d8ba8da;

int VM_1()
{
    unsigned int v0;  // [bp-0x18]

    for (v0 = 0; v0 < 5; v0 = g_7ff71d8ba8da)
    {
        g_7ff71d8ba8da = v0;
        g_7ff71d8ba8da = g_7ff71d8ba8da + 1;
    }
    printf(&g_7ff71d86cf20);
    return 0;
}
