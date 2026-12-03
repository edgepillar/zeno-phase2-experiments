#include <clang-c/Index.h>
#include <stdio.h>

int main(void)
{
    CXIndex index = clang_createIndex(0, 0);
    if (!index) {
        return 1;
    }

    CXString version = clang_getClangVersion();
    const char *text = clang_getCString(version);
    int status = text == NULL || puts(text) == EOF;
    clang_disposeString(version);
    clang_disposeIndex(index);
    return status;
}
