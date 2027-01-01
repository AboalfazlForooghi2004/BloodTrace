import os,subprocess,pathlib,tempfile,shutil
root=pathlib.Path(__file__).resolve().parents[1]
env=dict(os.environ,PATH=str(root/'cli')+':'+os.environ['PATH'])
def run(args,expected):
    out=subprocess.check_output(args,env=env,text=True)
    assert expected in out,(args,out)
run(['bloodtrace','__complete','--','ins'],'inspect')
run(['bloodtrace','__complete','--','inspect','--p'],'--pcap')
run(['bloodtrace','__complete','--','live','--view','fl'],'flows')
run(['bloodtrace','__complete','--','compare','fixtures/so'],'fixtures/source.pcap')
run(['bash','-c','source completions/bloodtrace.bash; COMP_WORDS=(bloodtrace inspect --p); COMP_CWORD=2; _bloodtrace; printf "%s\\n" "${COMPREPLY[@]}"'],'--pcap')
if shutil.which('zsh'):
    run(['zsh','-fc','autoload -Uz compinit; compinit -D; source completions/bloodtrace.zsh; function compadd() { print -rl -- "$@"; }; words=(bloodtrace inspect --p); CURRENT=3; PREFIX=--p; _bloodtrace'],'--pcap')
if shutil.which('fish'):
    run(['fish','-c','source completions/bloodtrace.fish; complete -C "bloodtrace inspect --p"'],'--pcap')
print('PASS contextual helper, Bash completion, available Zsh/Fish integration')
