typedef struct struct_0 {
    char padding_0[6301343];
    char field_60269f;
} struct_0;

extern char _io_stdin;
extern char g_6020a0;
extern char g_602580;
extern char g_6025a0;
extern char g_6025aa;
extern char g_602620;
extern char g_60269f;
extern char g_6026a0;
extern char g_6027a0;
extern char g_6027a1;
extern char g_6027a2;
extern char g_6027a3;

int VM_1()
{
    char v3;  // [bp-0x26]
    struct_0 *v6;  // rax
    unsigned long long v7;  // rax

    printf("Enter password: ");
    memset(&g_6026a0, 0, 0x100);
    fgets(&g_6026a0, 255, &_io_stdin);
    if (g_6026a0)
    {
        v6 = strlen(&g_6026a0);
        *((char *)(v6 + &g_60269f)) = 0;
    }
    g_6027a0 = 0;
    g_6025a0 = 1;
    strcpy(&g_6025aa, &g_6020a0);
    for (; *(g_6027a0 + (char *)&g_6026a0); g_6027a0 = 1 + g_6027a0);
    if (g_6027a0 != 35)
        g_6025a0 = 0;
    g_6027a0 = 0;
    while (true)
    {
        g_602620 = g_6027a0;
        g_6027a1 = *(g_6027a0 + (char *)&g_6026a0);
        g_6027a2 = g_6027a1;
        if (!g_6027a1)
            break;
        v3 = 99 ^ (char)((unsigned int)(g_6027a1 >> 1) | (unsigned int)(g_6027a1 * 128));
        g_6027a2 = 152;
        g_6027a1 = ~(152 + v3);
        if (g_602580 == 27)
        {
            v7 = ptrace();
            if (v7 == -1)
            {
                puts("NOOOOOOOOOOOOOOO!");
                exit(0);
            }
        }
        g_602580 = g_602580 + 1;
        g_6027a3 = 10;
        if (g_6027a1 != *(10 + (char *)&g_6025a0 + g_602620))
            g_6025a0 = 0;
        g_6027a0 = 1 + g_6027a0;
    }
    if (g_6025a0 == 1)
        puts("Yay, you got the flag!");
    else
        puts("NOOOOOOOOOOOOOOO!");
    return 0;
}
