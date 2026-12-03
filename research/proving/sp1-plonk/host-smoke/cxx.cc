#include <array>
#include <numeric>

int main()
{
    constexpr std::array<int, 3> values{1, 2, 3};
    return std::accumulate(values.begin(), values.end(), 0) == 6 ? 0 : 1;
}
