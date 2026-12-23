int VM_1()
{
    unsigned int v0;  // [bp-0x18]
    unsigned int v1;  // [bp-0x14]

    v1 = 0;
    for (v0 = 0; v0 < 5; v0 += 1)
    {
        v1 += 1;
    }
    printf("The Number is %d\n", v1);
    return 0;
}
