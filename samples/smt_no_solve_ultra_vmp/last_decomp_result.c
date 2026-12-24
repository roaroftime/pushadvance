int VM_1()
{
    void* v5;  // [bp-0x28]
    unsigned long v6;  // [bp-0x20], Other Possible Types: char
    unsigned long v7;  // [bp-0x18]

    v5 = 0;
    printf("Enter a number: ");
    scanf("%llu", &v6);
    for (; v6; v6 /= 10)
    {
        v7 = v5 * 32 + v5;
        v5 = v7 + v6 % 10;
        v5 ^= v5 >> 3;
    }
    if (v5 != 226292709949525)
        printf("Wrong!");
    else
        printf("Correct!");
    return 0;
}
