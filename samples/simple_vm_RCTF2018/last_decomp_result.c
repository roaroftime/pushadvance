extern unsigned int g_601090;
extern unsigned long long g_601098;
extern char g_6010a0;
extern char g_6010a4;
extern char g_c00001e0;
extern char g_c00001f0;
extern char g_c0000220;
extern char g_c0000221;
extern char g_c0000222;
extern char g_c0000223;
extern char g_c0000224;
extern char g_c0000225;
extern char g_c0000226;
extern char g_c0000230;

int VM_1()
{
    int tmp_2;  // tmp #2
    char v0;  // [bp-0x50]
    int tmp_13;  // tmp #13
    int tmp_34;  // tmp #34
    int tmp_11;  // tmp #11
    unsigned long long v3;  // rax
    unsigned long long v4;  // rdx
    unsigned long long v6;  // rdx
    char v7;  // dl

    fopen("p.bin", "rb");
    fseek(0xc0000000, 0, 2);
    ftell(0xc0000000);
    g_601090 = 396;
    fseek(0xc0000000, 0, 0);
    malloc(396);
    g_601098 = 3221225696;
    fread(0xc00000e0, 1, 396, 0xc0000000);
    fclose(0xc0000000);
    g_6010a4 = 0x100;
    while (true)
    {
        tmp_2 = g_6010a4 + 1;
        g_6010a4 = g_6010a4 + 1;
        putchar(*((char *)(3221225696 + tmp_2)));
        if (!g_c00001e0)
            break;
        g_c00001e0 = g_c00001e0 - 1;
    }
    g_6010a4 = 272;
    while (true)
    {
        g_6010a4 = g_6010a4 + 1;
        rsp<8> = &v0;
        (char)v3 = getchar();
        *((char *)(3221225696 + g_6010a4)) = v3;
        if (!g_c00001f0)
            break;
        g_c00001f0 = g_c00001f0 - 1;
    }
    while (true)
    {
        tmp_13 = *((char *)(3221225696 + g_c0000220 + 241));
        v4 = *((char *)(3221225696 + g_c0000220 + 241));
        tmp_34 = v4;
        g_c0000223 = v4;
        g_c0000221 = ~(tmp_13 & g_c0000220);
        v6 = ~(g_c0000220) | tmp_13;
        g_c0000222 = v6;
        v7 = ~((char)v6 & ~(tmp_34 & ~(tmp_13 & g_c0000220)));
        g_c0000224 = v7;
        *((char *)(3221225696 + g_c0000220 + 241)) = v7;
        g_c0000220 = g_c0000220 + 1;
        if (!g_c0000225)
            break;
        g_c0000225 = g_c0000225 - 1;
    }
    while (true)
    {
        if (*((char *)(3221225696 + g_c0000226 + 273)) != *((char *)(3221225696 + g_c0000226 + 5)))
        {
            g_6010a4 = 336;
            while (true)
            {
                tmp_2 = g_6010a4 + 1;
                g_6010a4 = g_6010a4 + 1;
                tmp_11 = *((char *)(3221225696 + tmp_2));
                g_6010a0 = *((char *)(3221225696 + tmp_2));
                putchar(tmp_11);
                if (!g_c0000230)
                    break;
                g_c0000230 = g_c0000230 - 1;
            }
        }
        else if (g_c0000226)
        {
            g_c0000226 = g_c0000226 - 1;
        }
        else
        {
            g_6010a4 = 342;
            while (true)
            {
                tmp_2 = g_6010a4 + 1;
                g_6010a4 = g_6010a4 + 1;
                tmp_11 = *((char *)(3221225696 + tmp_2));
                g_6010a0 = *((char *)(3221225696 + tmp_2));
                putchar(tmp_11);
                if (!g_c0000230)
                    break;
                g_c0000230 = g_c0000230 - 1;
            }
        }
    }
    free(0xc00000e0);
    return 0;
}
