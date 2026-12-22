package lfc.owner.android.api;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;

/** Bounded LFC JSON value subset (integers only), not a general JSON or security library. */
public final class Json {
    private final String text;
    private int pos,nodes;
    private Json(String text){this.text=text;}

    public static Object parse(byte[] bytes){
        if(bytes==null||bytes.length>262144)throw bad();
        try{
            String text=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            Json p=new Json(text);Object value=p.value(0);p.space();if(p.pos!=text.length())throw bad();return value;
        }catch(CharacterCodingException e){throw bad();}
    }
    private static IllegalArgumentException bad(){return new IllegalArgumentException("Invalid bounded JSON");}
    private void space(){while(pos<text.length()&&" \t\r\n".indexOf(text.charAt(pos))>=0)pos++;}
    private boolean take(char c){space();if(pos<text.length()&&text.charAt(pos)==c){pos++;return true;}return false;}
    private void need(char c){if(!take(c))throw bad();}
    private Object value(int depth){
        if(depth>32||++nodes>10000)throw bad();space();if(pos>=text.length())throw bad();
        char c=text.charAt(pos);
        if(c=='"')return string();
        if(c=='{'){
            pos++;Map<String,Object> result=new LinkedHashMap<>();if(take('}'))return result;
            do{space();String key=string();if(key.length()>256||result.containsKey(key))throw bad();need(':');result.put(key,value(depth+1));}while(take(','));
            need('}');return result;
        }
        if(c=='['){
            pos++;List<Object> result=new ArrayList<>();if(take(']'))return result;
            do{result.add(value(depth+1));}while(take(','));need(']');return result;
        }
        if(text.startsWith("true",pos)){pos+=4;return Boolean.TRUE;}
        if(text.startsWith("false",pos)){pos+=5;return Boolean.FALSE;}
        if(text.startsWith("null",pos)){pos+=4;return null;}
        int start=pos;if(c=='-')pos++;
        if(pos>=text.length()||!digit(text.charAt(pos)))throw bad();
        if(text.charAt(pos)=='0')pos++;else while(pos<text.length()&&digit(text.charAt(pos)))pos++;
        if(pos-start>17)throw bad();
        try{long n=Long.parseLong(text.substring(start,pos));if(n>9007199254740991L||n< -9007199254740991L)throw bad();return n;}
        catch(NumberFormatException e){throw bad();}
    }
    private static boolean digit(char c){return c>='0'&&c<='9';}
    private int hex(){
        if(pos+4>text.length())throw bad();int n=0;
        for(int i=0;i<4;i++){
            char c=text.charAt(pos++);int v=(c>='0'&&c<='9')?c-'0':(c>='a'&&c<='f')?c-'a'+10:(c>='A'&&c<='F')?c-'A'+10:-1;
            if(v<0)throw bad();n=(n<<4)|v;
        }
        return n;
    }
    private String string(){
        if(pos>=text.length()||text.charAt(pos++)!='"')throw bad();StringBuilder out=new StringBuilder();
        while(pos<text.length()){
            char c=text.charAt(pos++);
            if(c=='"'){String value=out.toString();if(value.getBytes(StandardCharsets.UTF_8).length>16384)throw bad();return value;}
            if(c<32)throw bad();
            if(c=='\\'){
                if(pos>=text.length())throw bad();char esc=text.charAt(pos++);
                switch(esc){
                    case '"':case '\\':case '/':out.append(esc);break;
                    case 'b':out.append('\b');break;case 'f':out.append('\f');break;case 'n':out.append('\n');break;case 'r':out.append('\r');break;case 't':out.append('\t');break;
                    case 'u':
                        char first=(char)hex();
                        if(Character.isHighSurrogate(first)){
                            if(pos+2>text.length()||text.charAt(pos++)!='\\'||text.charAt(pos++)!='u')throw bad();
                            char second=(char)hex();if(!Character.isLowSurrogate(second))throw bad();out.append(first).append(second);
                        }else if(Character.isLowSurrogate(first))throw bad();else out.append(first);
                        break;
                    default:throw bad();
                }
            }else if(Character.isHighSurrogate(c)){
                if(pos>=text.length()||!Character.isLowSurrogate(text.charAt(pos)))throw bad();out.append(c).append(text.charAt(pos++));
            }else if(Character.isLowSurrogate(c))throw bad();else out.append(c);
            if(out.length()>16384)throw bad();
        }
        throw bad();
    }
}
