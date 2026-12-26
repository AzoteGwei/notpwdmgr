// SPDX-License-Identifier: BSD-3-Clause
// PROTOTYPE. Counts how much freed secret data stays in memory. Run it with
// LD_PRELOAD set to an allocator, to compare allocators. 0 is the goal.
// After freeing many buffers holding a marker, count markers left in writable memory.
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
int main(){ { std::vector<std::string> v; for(int s: {32,200,3000,20000}) for(int i=0;i<200;i++){ std::string x; for(int k=0;k+8<=s;k+=8) x+="S3CR3T!!"; v.push_back(x);} }
 long found=0; std::ifstream maps("/proc/self/maps"); FILE*mem=fopen("/proc/self/mem","rb"); setvbuf(mem,nullptr,_IONBF,0); std::string l; static char buf[1<<16];
 while(std::getline(maps,l)){ unsigned long a,b; char p[5]; sscanf(l.c_str(),"%lx-%lx %4s",&a,&b,p); if(p[0]!='r'||p[1]!='w'||l.find("[stack]")!=l.npos) continue;
  if((unsigned long)buf>=a&&(unsigned long)buf<b) continue;
  for(unsigned long q=a;q<b;q+=sizeof buf){ size_t want=b-q<sizeof buf?b-q:sizeof buf; if(fseeko(mem,q,SEEK_SET))break; size_t n=fread(buf,1,want,mem); for(size_t i=0;i+8<=n;i+=8) if(!memcmp(buf+i,"S3CR3T!!",8)) found++; } }
 printf("%ld",found);}
