#include <afxwin.h>
#include <XTToolkitPro.h>
#include <boost/signals.hpp>
#pragma comment(lib, "ToolkitPro1113vc80U.lib")
void ConfigureFrame(HWND hWnd, CWnd* pFrame) {
    CXTPCommandBars* pBars = 0;
    CXTPRibbonBar* pRibbon = 0;
    CXTPReportControl* pGrid = 0;
    SetWindowLong(hWnd, GWL_USERDATA, PtrToLong(pFrame));
}
