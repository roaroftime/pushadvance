void* VM_1(void* v21)
{
    unsigned int v0;  // [bp-0x1030]
    unsigned int v1;  // [bp-0x102c]
    unsigned int v2;  // [bp-0x1028]
    void* v3;  // [bp-0x1024]
    void* v4;  // [bp-0x1020]
    void* v5;  // [bp-0x101c]
    unsigned int v6;  // [bp-0x1018]
    unsigned int v7;  // [bp-0x1014]
    void* v8;  // [bp-0x1010]
    void* v9;  // [bp-0x100c]
    char v10;  // [bp-0x1008]
    char v11;  // [bp-0x808]
    char v12;  // [bp-0x408]
    void* v13;  // [bp-0xe8]
    void* v14;  // [bp-0x18]
    unsigned int v15;  // [bp-0x14], Other Possible Types: void*, unsigned int *
    unsigned short v16;  // [bp-0x12]
    unsigned int v17;  // [bp-0x10], Other Possible Types: unsigned int *, void*
    unsigned int v18;  // [bp-0xc], Other Possible Types: unsigned int *, void*
    char v19;  // [bp-0x8]
    char v20;  // [bp-0x4]
    void* v22;  // eax
    unsigned int v23;  // eax
    unsigned int v24;  // eax
    unsigned int v25;  // eax
    void* v26;  // eax
    unsigned int v27;  // eax
    void* v28;  // eax
    unsigned int v29;  // eax

    esp<4> = &v19;
    sub_402530();
    v7 = 0x100;
    memcpy(&v11, v21, 0x400);
    memset(&v12, 0, 0x400);
    v22 = sub_4024d0(0x200, &v11);
    v8 = v22;
    if (!v22)
        return v8;
    v9 = 0;
    do
    {
        if (*((int *)(&v11 + 0x4 * v9)) > 0)
            sub_402350(v8, v9);
        v9 += 1;
    } while (v9 < 0x100);
    while (true)
    {
        v17 = &v8[4];
        if (!(*(v17) - 1 >= 0) || !(*(v17) > 1))
            break;
        v23 = _heap_remove(v8);
        v6 = v23;
        v24 = _heap_remove(v8);
        v1 = v24;
        *((int *)&(&v11)[4 * v7]) = *((int *)&(&v11)[4 * v6]) + *((int *)&(&v11)[4 * v1]);
        sub_402350(v8, v7);
        *((unsigned int *)&(&v10)[4 * v6]) = v7;
        *((unsigned int *)&(&v10)[4 * v1]) = ~(-1 + v7);
        v7 += 1;
    }
    v25 = _heap_remove(v8);
    v6 = v25;
    *((unsigned int *)&(&v10)[4 * v6]) = v6;
    _heap_destroy(v8);
    v26 = malloc(0x400);
    v4 = v26;
    for (v9 = 0; v9 < 0x100; v9 = v18)
    {
        v2 = 0;
        v3 = 0;
        v15 = v9 * 4;
        v17 = v15 + &v20;
        v17 = -2052 + v17;
        if (!*(v17))
        {
            v14 = v9 * 4;
            v15 = v14 + v4;
            *(v15) = 0;
        }
        else
        {
            v5 = v9;
            while (true)
            {
                v17 = v5 * 4;
                v18 = v17 + &v20;
                v18 = -4100 + v18;
                v18 = *(v18);
                v27 = abs(v18);
                if (v27 == v5)
                    break;
                v15 = v5 * 4;
                v17 = v15 + &v20;
                v17 = -4100 + v17;
                if (*(v17) < 0)
                    v0 = 0;
                else
                    v0 = 1;
                v13 = v3;
                v16 = (char)v13;
                v15 = v0 << ((char)v16 & 31);
                v18 = ~(v2);
                v17 = ~(v15);
                v18 = ~(v17 & v18);
                v15 = v18;
                v2 = v15;
                v17 = v5 * 4;
                v18 = v17 + &v20;
                v18 = -4100 + v18;
                v18 = *(v18);
                v28 = abs(v18);
                v5 = v28;
                v3 += 1;
            }
            v29 = malloc(8);
            *((unsigned int *)(0x4 * v9 + (char *)v4)) = v29;
            *((void* *)*((int *)(0x4 * v9 + (char *)v4))) = v3;
            *((unsigned int *)(4 + *((int *)(0x4 * v9 + (char *)v4)))) = v2;
        }
        v18 = v9 + 1;
    }
    return v4;
}
