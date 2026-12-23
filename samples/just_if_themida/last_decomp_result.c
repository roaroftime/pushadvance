int VM_1()
{
    char v0;  // [bp-0x18]

    scanf("%d", &v0);
    if (*((int *)&v0) != 5)
        printf("Wrong");
    else
        printf("Correct");
    return 0;
}
