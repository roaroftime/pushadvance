int VM_1()
{
    unsigned int v5;  // [bp-0x114]
    unsigned int v6;  // [bp-0xf4]

    Nop();
    v5 = 0;
    for (v6 = 0; v6 < 5; v6 += 1)
    {
        v5 += 1;
    }
    printf("The Number is %d\n", v5);
    return 0;
}
