extern char g_7ff7544fc008;
extern char g_7ff7544fc010;

int VM_1()
{
    char v0;  // [bp-0x18]

    scanf(sub_7ff7544fc000, (unsigned int)&v0);
    if (*((int *)&v0) != 5)
        printf(&g_7ff7544fc010);
    else
        printf(&g_7ff7544fc008);
    return 0;
}
