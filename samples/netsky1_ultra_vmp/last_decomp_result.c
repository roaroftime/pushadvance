int VM_1()
{
    int tmp_1228;  // tmp #1228
    int tmp_1247;  // tmp #1247
    int tmp_1275;  // tmp #1275
    int tmp_619;  // tmp #619
    unsigned int *v4;  // [bp-0x1498]
    unsigned long v10;  // [bp-0x1430], Other Possible Types: unsigned int
    char v13;  // [bp-0x1340]
    unsigned long v14;  // [bp-0x1338]
    unsigned long v15;  // [bp-0x1310]
    unsigned long long v16;  // [bp-0x12d8]
    unsigned long v17;  // [bp-0x12d2]
    unsigned long v18;  // [bp-0x12ca], Other Possible Types: unsigned long long
    unsigned long v19;  // [bp-0x12c6]
    unsigned long v20;  // [bp-0x12c2], Other Possible Types: unsigned int, unsigned long long
    unsigned long long v21;  // [bp-0x12c0]
    unsigned int v22;  // [bp-0x12be]
    unsigned long long v23;  // [bp-0x12b8]
    unsigned int *v24;  // [bp-0x12b0], Other Possible Types: unsigned long
    unsigned int v25;  // [bp-0x12ac]
    char v26;  // [bp-0x12a8]
    unsigned int v27;  // [bp-0x1288]
    unsigned int *v28;  // [bp-0x1280]
    unsigned int *v29;  // [bp-0x1278]
    char v30;  // [bp-0x1270]
    unsigned int v31;  // [bp-0x126c]
    unsigned long v32;  // [bp-0x1268]
    unsigned long v33;  // [bp-0x1260]
    unsigned int v34;  // [bp-0x1258]
    char v35;  // [bp-0x1250]
    char v36;  // [bp-0x1248]
    char v37;  // [bp-0x248]
    char v38;  // [bp-0x138]
    char v39;  // [bp-0x12c]
    unsigned int *v41;  // rax
    unsigned long long v42;  // rax
    unsigned long long v43;  // rax
    unsigned long long v44;  // rax
    unsigned int *v45;  // rax
    unsigned long long v46;  // rax
    unsigned long long v47;  // rax
    char *v48;  // rax
    unsigned long v49;  // d
    unsigned long long v50;  // id
    unsigned long long v51;  // ac
    unsigned long long v52;  // rax
    unsigned long long v53;  // rbx
    unsigned int *v54;  // rax
    unsigned long long v56;  // rax

    memcpy(&v38, "NOTEPAD.EXE", 12);
    memset(&v39, 0, 248);
    v41 = LoadLibraryA("Psapi.dll");
    v29 = v41;
    if (!v41)
        return -1;
    v42 = MyGetProcAddress(v29, "EnumProcessModules");
    v32 = v42;
    v43 = MyGetProcAddress(v29, "GetModuleBaseNameA");
    v33 = v43;
    if (!(v32 && v33))
    {
        FreeLibrary(v29);
        return -1;
    }
    v44 = K32EnumProcesses(&v36, 0x1000, &v30);
    if (!(unsigned int)v44)
    {
        FreeLibrary(v29);
        return -1;
    }
    v31 = *((int *)&v30) / 4;
    v27 = 0;
    while (true)
    {
        if (v27 >= v31)
        {
            FreeLibrary(v29);
            return 0;
        }
        strcpy(&v37, "Unknown");
        v45 = OpenProcess(1040, 0, *((int *)&(&v36)[4 * v27]));
        v4 = v45;
        if (v45)
        {
            v46 = K32EnumProcessModules(v4, &v35, 8, &v30);
            if ((unsigned int)v46)
            {
                v47 = K32GetModuleBaseNameA(v4, *((long long *)&v35), &v37, 260);
                v34 = v47;
            }
        }
        CloseHandle(v4);
        v48 = strupr(&v37);
        *((int *)&v14) = [D] amd64g_calculate_rflags_all(0x0<64>, cc_dep1<8>, 0x0<64>, 0x0<64>);
        v49 = (v14 >> 10 == 1 ? -1 : 1);
        v50 = v14 >> 21 & 1;
        v51 = v14 >> 18 & 1;
        v52 = strcmp(v48, &v38);
        v53 = &v13;
        if (!(unsigned int)v52)
            break;
        v25 = v27 + 1;
        v27 = v25;
    }
    v10 = &v38;
    v22 = v10;
    v20 = ~((int)v10);
    tmp_1228 = *((int *)((char *)&(&v10)[46] + 2));
    v22 = v20 + *((int *)((char *)&(&v10)[46] + 2));
    v19 = [D] amd64g_calculate_rflags_all(0x3<64>, Conv(32->64, Load(addr=stack_base-4802, size=4, endness=Iend_LE)), t1228, 0x0<64>) | v49 & 0x400 | v50 * 0x200000 & 0x200000 | v51 * 0x40000 & 0x40000;
    tmp_1247 = v19;
    v20 = v22;
    tmp_1275 = ~(v20 | v22);
    v22 = ~(v20 | v22);
    v19 = [D] amd64g_calculate_rflags_all(0x13<64>, t1275, 0x0<64>, 0x0<64>) | v49 & 0x400 | v50 * 0x200000 & 0x200000 | v51 * 0x40000 & 0x40000;
    tmp_619 = v19;
    v10 = v22;
    v20 = tmp_1247;
    v18 = tmp_1247;
    v20 = ~(v18 | v20);
    v20 = 2069 & ~(v20);
    v18 = tmp_619;
    v17 = tmp_619;
    v18 = ~(v17 & v18);
    v18 = -2070 & ~(v18);
    v20 = v18 + v20;
    v23 = v27 * 4;
    v24 = &(&v26)[v23];
    v24 = 96 + v24;
    v25 = *(v24);
    v16 = v25;
    v15 = v20;
    v21 = v16;
    v54 = OpenProcess(1, v10, v21);
    v28 = v54;
    if (!v54)
    {
        FreeLibrary(v29);
        return -1;
    }
    v56 = TerminateProcess(v28, 0);
    if ((unsigned int)v56)
    {
        CloseHandle(v28);
        FreeLibrary(v29);
        return 0;
    }
    CloseHandle(v28);
    FreeLibrary(v29);
    return -1;
}
