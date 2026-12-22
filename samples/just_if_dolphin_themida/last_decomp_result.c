extern char g_7ff795d3c008;
extern char g_7ff795d3c010;

int VM_1()
{
    char v0;  // [bp-0x18]

    scanf(sub_7ff795d3c000, (unsigned int)&v0);
    if (*((int *)&v0) == 5)
        printf(&g_7ff795d3c008);
    else
        printf(&g_7ff795d3c010);
    return 0;
}
