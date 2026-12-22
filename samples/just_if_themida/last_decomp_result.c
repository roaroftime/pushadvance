extern char g_7ff7544fc008;
extern char g_7ff75452ef16;

int VM_1()
{
    char v0;  // [bp-0x18]

    scanf(sub_7ff7544fc000, (unsigned int)&v0);
    if (*((int *)&v0) == 5)
    {
        printf(&g_7ff7544fc008);
    }
    else
    {
        g_7ff75452ef16 = 32103;
        printf(g_7ff75452ef16 + sub_7ff7544f42a9);
    }
    return 0;
}
