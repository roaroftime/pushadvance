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
    printf("The Number is %d\n", v2);
    return 0;
}
