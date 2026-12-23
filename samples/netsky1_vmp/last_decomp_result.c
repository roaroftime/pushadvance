int VM_1()
{
    unsigned long v2;  // [bp-0x1490]
    unsigned int *v8;  // [bp-0x1408]
    unsigned int *v10;  // [bp-0x12b0]
    unsigned int v11;  // [bp-0x12ac]
    char v12;  // [bp-0x12a8]
    unsigned int v13;  // [bp-0x1288]
    unsigned int *v14;  // [bp-0x1280]
    unsigned int *v15;  // [bp-0x1278]
    char v16;  // [bp-0x1270]
    unsigned int v17;  // [bp-0x126c]
    unsigned long v18;  // [bp-0x1268]
    unsigned long v19;  // [bp-0x1260]
    unsigned int v20;  // [bp-0x1258]
    char v21;  // [bp-0x1250]
    char v22;  // [bp-0x1248]
    char v23;  // [bp-0x248]
    char v24;  // [bp-0x138]
    char v25;  // [bp-0x12c]
    unsigned int *v27;  // rax
    unsigned long long v28;  // rax
    unsigned long long v29;  // rax
    unsigned long long v30;  // rax
    unsigned int *v31;  // rax
    unsigned long long v32;  // rax
    unsigned long long v33;  // rax
    char *v34;  // rax
    unsigned long long v35;  // rax
    unsigned int *v36;  // rax
    unsigned long long v38;  // rax

    memcpy(&v24, "NOTEPAD.EXE", 12);
    memset(&v25, 0, 248);
    v27 = LoadLibraryA("Psapi.dll");
    v15 = v27;
    if (!v27)
        return -1;
    v28 = MyGetProcAddress(v15, "EnumProcessModules");
    v18 = v28;
    v29 = MyGetProcAddress(v15, "GetModuleBaseNameA");
    v19 = v29;
    if (!(v18 && v19))
    {
        FreeLibrary(v15);
        return -1;
    }
    (unsigned int)v30 = K32EnumProcesses(&v22, 0x1000, &v16);
    if (!(unsigned int)v30)
    {
        FreeLibrary(v15);
        return -1;
    }
    v17 = *((int *)&v16) / 4;
    v13 = 0;
    while (true)
    {
        if (v13 >= v17)
        {
            FreeLibrary(v15);
            return 0;
        }
        strcpy(&v23, "Unknown");
        v31 = OpenProcess(1040, 0, *((int *)&(&v22)[4 * v13]));
        v8 = v31;
        v14 = v8;
        if (v31)
        {
            (unsigned int)v32 = K32EnumProcessModules(v14, &v21, 8, &v16);
            if ((unsigned int)v32)
            {
                (unsigned int)v33 = K32GetModuleBaseNameA(v14, *((long long *)&v21), &v23, 260);
                v2 = v33;
                v20 = v2;
            }
        }
        CloseHandle(v8);
        v34 = strupr(&v23);
        v35 = strcmp(v34, &v24);
        v2 = v35;
        if (!(int)v2)
            break;
        v11 = v13 + 1;
        v13 = v11;
    }
    v10 = &(&v12)[96 + 4 * v13];
    v11 = *(v10);
    v36 = OpenProcess(1, 0, v11);
    v14 = v36;
    if (!v36)
    {
        FreeLibrary(v15);
        return -1;
    }
    (unsigned int)v38 = TerminateProcess(v14, 0);
    v2 = v38;
    if (!(int)v2)
    {
        CloseHandle(v14);
        FreeLibrary(v15);
        return -1;
    }
    CloseHandle(v14);
    FreeLibrary(v15);
    return 0;
}
