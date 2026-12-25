int VM_1()
{
    unsigned long v0;  // [bp-0x11a0], Other Possible Types: void*, unsigned long long
    void* v1;  // [bp-0x28]
    unsigned long v2;  // [bp-0x20], Other Possible Types: char

    v1 = 0;
    printf("Enter a number: ");
    scanf("%llu", &v2);
    for (; v2; v2 /= 10)
    {
        v0 = v1 * 32;
        v0 += v1;
        v0 += v2 % 10;
        v1 = v0;
        v0 >>= 3;
        v0 = v1 ^ v0;
        v1 = v0;
    }
    if (v1 != 226292709949525)
        printf("Wrong!");
    else
        printf("Correct!");
    return 0;
}
