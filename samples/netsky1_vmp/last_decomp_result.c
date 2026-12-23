extern char g_14000e320;
extern char g_14000e330;
extern char g_14000e348;
extern char g_14000e368;

int VM_1()
{
    unsigned int v0;  // [bp-0x1498]
    unsigned int v1;  // [bp-0x1494]
    unsigned long v2;  // [bp-0x1490]
    unsigned int v5;  // [bp-0x1420]
    unsigned int v6;  // [bp-0x141c]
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
    unsigned long long v26;  // rcx
    unsigned long long v27;  // rcx
    unsigned int *v28;  // rax
    unsigned long long v29;  // rax
    unsigned long long v30;  // rax
    unsigned long long v31;  // rax
    unsigned int v32;  // eax
    unsigned int *v33;  // rax
    unsigned long long v34;  // rax
    unsigned long long v35;  // rax
    char *v36;  // rax
    unsigned long long v37;  // rax
    unsigned int *v38;  // rax
    unsigned long long v39;  // rax

    for (v26 = 11; v26; v26 -= 1);
    for (v27 = 247; v27; v27 -= 1);
    v28 = LoadLibraryA(&g_14000e320);
    v15 = v28;
    if (!v28)
    {
        v32 = -1;
    }
    else
    {
        v29 = MyGetProcAddress(v15, &g_14000e330);
        v18 = v29;
        v30 = MyGetProcAddress(v15, &g_14000e348);
        v19 = v30;
        if (!v18 || !v19)
        {
            FreeLibrary(v15);
            v32 = -1;
        }
        else
        {
            (unsigned int)v31 = K32EnumProcesses(&v22, 0x1000, &v16);
            if (!(unsigned int)v31)
            {
                FreeLibrary(v15);
                v32 = -1;
            }
            else
            {
                v17 = (0 CONCAT *((int *)&v16)) /m 4;
                v13 = 0;
                while (true)
                {
                    if (v13 >= v17)
                    {
                        FreeLibrary(v15);
                        v32 = 0;
                    }
                    else
                    {
                        strcpy(&v23, &g_14000e368);
                        v5 = v13;
                        v6 = 0;
                        v33 = OpenProcess(1040, 0, *((int *)&(&v22)[4 * *((long long *)&v5)]));
                        v8 = v33;
                        v14 = v8;
                        if (v33)
                        {
                            (unsigned int)v34 = K32EnumProcessModules(v14, &v21, 8, &v16);
                            if ((unsigned int)v34)
                            {
                                (unsigned int)v35 = K32GetModuleBaseNameA(v14, *((long long *)&v21), &v23, 260);
                                v2 = v35;
                                v20 = v2;
                            }
                        }
                        CloseHandle(v8);
                        v36 = strupr(&v23);
                        v37 = strcmp(v36, &v24);
                        v2 = v37;
                        if ((int)v2)
                        {
                            v11 = v13 + 1;
                            v13 = v11;
                        }
                        else
                        {
                            v0 = v13;
                            v1 = 0;
                            v10 = &(&v12)[96 + 4 * *((long long *)&v0)];
                            v11 = *(v10);
                            v38 = OpenProcess(1, 0, v11);
                            v14 = v38;
                            if (!v38)
                            {
                                FreeLibrary(v15);
                                v32 = -1;
                            }
                            else
                            {
                                (unsigned int)v39 = TerminateProcess(v14, 0);
                                v2 = v39;
                                if ((int)v2)
                                {
                                    CloseHandle(v14);
                                    FreeLibrary(v15);
                                    v32 = 0;
                                }
                                else
                                {
                                    CloseHandle(v14);
                                    FreeLibrary(v15);
                                    v32 = -1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return v32;
}
