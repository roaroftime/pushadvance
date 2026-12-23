int VM_1()
{
    void* v3;  // [bp-0x28]
    unsigned long v4;  // [bp-0x20], Other Possible Types: char
    unsigned long v5;  // [bp-0x18]

    v3 = 0;
    printf("Enter a number: ");
    scanf("%llu", &v4);
    for (; v4; v4 /= 10)
    {
        v5 = v3 * 32 + v3;
        v3 = v5 + v4 % 10;
        v3 ^= v3 >> 3;
    }
    if (v3 != 226292709949525)
        printf("Wrong!");
    else
        printf("Correct!");
    return 0;
}
